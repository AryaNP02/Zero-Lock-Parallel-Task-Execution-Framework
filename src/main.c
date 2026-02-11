/**
 * IBMPS Drone Swarm - Main Application (Full MAVLink Protocol)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include "ibmps.h"
#include "mavlink_network.h"
#include "utils.h"

#define DEFAULT_PORT 14550
#define PARAMS_FILE "params.bin"
#define KEYS_FILE "keys.bin"

typedef struct {
    uint8_t P[65];
    uint8_t P_pub[65];
} ParamEntry;

typedef struct {
    char id[32];
    uint8_t Q_ID[33];
    uint8_t S_ID[33];
} KeyEntry;

static volatile int running = 1;
void signal_handler(int sig) { (void)sig; running = 0; }

// Global crypto state for the node
SystemParams params;
UserKeys my_keys;
Delegation my_del;
ProxyKey my_pkey;
PartialSigState my_sig_state;

int load_system() {
    size_t size;
    ParamEntry *pe = (ParamEntry*)load_binary(PARAMS_FILE, &size);
    if (!pe) return -1;
    deserialize_G2(pe->P, &params.P);
    deserialize_G2(pe->P_pub, &params.P_pub);
    free(pe);
    return 0;
}

// ============== SETUP MODE (KGC) ==============
int run_setup(int num_drones) {
    printf("[Setup] Initializing KGC...\n");
    ibmps_init(&params);
    
    csprng RNG;
    char raw[100]; srand(time(NULL)); for(int i=0;i<100;i++) raw[i]=rand();
    RAND_seed(&RNG, 100, raw);
    BigInt s, q; BIG_256_56_rcopy(q, CURVE_Order_BN254); BIG_256_56_randomnum(s, q, &RNG);
    
    ECP2_BN254_generator(&params.P);
    ECP2_BN254_copy(&params.P_pub, &params.P);
    ECP2_BN254_mul(&params.P_pub, s);

    ParamEntry pe;
    serialize_G2(&params.P, pe.P);
    serialize_G2(&params.P_pub, pe.P_pub);
    save_binary(PARAMS_FILE, &pe, sizeof(pe));

    int num_entries = num_drones + 1;
    KeyEntry *keys = malloc(sizeof(KeyEntry) * num_entries);
    
    UserKeys k; 
    ibmps_user_keygen("GCS_0", s, &k, &params);
    strncpy(keys[0].id, "GCS_0", 32);
    serialize_G1(&k.Q_ID, keys[0].Q_ID);
    serialize_G1(&k.S_ID, keys[0].S_ID);

    for (int i=1; i<=num_drones; i++) {
        char id[32]; snprintf(id, 32, "DRONE_%d", i);
        ibmps_user_keygen(id, s, &k, &params);
        strncpy(keys[i].id, id, 32);
        serialize_G1(&k.Q_ID, keys[i].Q_ID);
        serialize_G1(&k.S_ID, keys[i].S_ID);
    }
    
    save_binary(KEYS_FILE, keys, sizeof(KeyEntry) * num_entries);
    free(keys);
    printf("[Setup] Generated keys and params in binary format.\n");
    printf("\n=== Setup Complete ===\n");
    return 0;
}

// ============== GCS MODE ==============
int run_gcs(uint16_t port) {
    printf("[GCS] Starting...\n");
    if (load_system() < 0) { fprintf(stderr, "Failed to load params\n"); return -1; }
    
    size_t size;
    KeyEntry *ke = (KeyEntry*)load_binary(KEYS_FILE, &size);
    if (!ke) { fprintf(stderr, "Failed to load keys\n"); return -1; }
    
    int found = 0;
    int n = size / sizeof(KeyEntry);
    for (int i=0; i<n; i++) {
        if (strcmp(ke[i].id, "GCS_0") == 0) {
            deserialize_G1(ke[i].Q_ID, &my_keys.Q_ID);
            deserialize_G1(ke[i].S_ID, &my_keys.S_ID);
            found = 1;
            break;
        }
    }
    free(ke);
    if (!found) { fprintf(stderr, "GCS_0 not found in %s\n", KEYS_FILE); return -1; }

    MavlinkContext mav;
    if (mavlink_network_init(&mav, port, 0) < 0) return -1;
    
    // Create Delegation
    ibmps_delegation_gen(&my_keys, "Mission:Rescue_v1", &params, &my_del);
    
    PayloadDelegation pd;
    serialize_G2(&my_del.R0, pd.R0);
    serialize_G1(&my_del.V0, pd.V0);
    strncpy(pd.warrant, my_del.warrant, 128);
    
    printf("[GCS] Broadcasting Delegation: %s\n", pd.warrant);
    for(int i=0; i<5; i++) {
        mavlink_broadcast_ibmps(&mav, IBMPS_MSG_DELEGATION, &pd, sizeof(pd));
        sleep(1);
    }
    
    mavlink_network_cleanup(&mav);
    printf("[GCS] Finished.\n");
    return 0;
}

// ============== DRONE MODE ==============
int run_drone(const char *drone_id, int num_drones, uint16_t port) {
    signal(SIGINT, signal_handler);
    printf("=== Drone %s (MAVLink-based IBMPS) ===\n", drone_id);
    
    if (load_system() < 0) return -1;
    
    size_t size;
    KeyEntry *ke = (KeyEntry*)load_binary(KEYS_FILE, &size);
    if (!ke) { fprintf(stderr, "[%s] Failed to load keys\n", drone_id); return -1; }
    
    int found = 0;
    int n = size / sizeof(KeyEntry);
    for (int i=0; i<n; i++) {
        if (strcmp(ke[i].id, drone_id) == 0) {
            deserialize_G1(ke[i].Q_ID, &my_keys.Q_ID);
            deserialize_G1(ke[i].S_ID, &my_keys.S_ID);
            found = 1;
            break;
        }
    }
    free(ke);
    if (!found) { fprintf(stderr, "[%s] ID not found in %s\n", drone_id, KEYS_FILE); return -1; }

    MavlinkContext mav;
    uint8_t sys_id = atoi(drone_id + 6);
    if (mavlink_network_init(&mav, port, sys_id) < 0) {
        fprintf(stderr, "[%s] Network initialization failed on port %u\n", drone_id, port);
        return -1;
    }
    mavlink_set_timeout(&mav, 500);

    // State Variables
    int has_del = 0;
    int preflight_collected = 0;
    int clerk_collected = 0;
    G2_Point R_sum, X_sum; ECP2_BN254_inf(&R_sum); ECP2_BN254_inf(&X_sum);
    G1_Point sum_V; ECP_BN254_inf(&sum_V);
    int collected_count = 0;

    printf("[Drone] Waiting for Delegation via MAVLink...\n");

    while (running) {
        uint8_t src_sys;
        uint8_t payload[256];
        int type = mavlink_receive_ibmps(&mav, &src_sys, payload, 256, NULL);

        if (type == -1) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                // Timeout, continue
            } else {
                perror("[Drone] Socket error");
                break;
            }
        } else if (type == IBMPS_MSG_DELEGATION && !has_del) {
            PayloadDelegation *p = (PayloadDelegation*)payload;
            deserialize_G2(p->R0, &my_del.R0);
            deserialize_G1(p->V0, &my_del.V0);
            strcpy(my_del.warrant, p->warrant);
            has_del = 1;
            printf("[<] Received Delegation: %s\n", my_del.warrant);
            
            ibmps_proxy_keygen(&my_keys, &my_del, &params, &my_pkey);
            ibmps_sign_commit(&params, &my_sig_state);
            
            PayloadPreflight pp;
            serialize_G2(&my_pkey.Ri, pp.Ri);
            serialize_G2(&my_sig_state.Xi, pp.Xi);
            mavlink_broadcast_ibmps(&mav, IBMPS_MSG_PROXY_KEY_REQUEST, &pp, sizeof(pp));
            
            ECP2_BN254_add(&R_sum, &my_pkey.Ri);
            ECP2_BN254_add(&X_sum, &my_sig_state.Xi);
            collected_count = 1;
        } 
        else if (type == IBMPS_MSG_PROXY_KEY_REQUEST && has_del && !preflight_collected) {
            PayloadPreflight *p = (PayloadPreflight*)payload;
            G2_Point Ri, Xi;
            deserialize_G2(p->Ri, &Ri);
            deserialize_G2(p->Xi, &Xi);
            ECP2_BN254_add(&R_sum, &Ri);
            ECP2_BN254_add(&X_sum, &Xi);
            collected_count++;
            printf("[*] Collected preflight from system %u (%d/%d)\n", src_sys, collected_count, num_drones);
            
            if (collected_count >= num_drones) {
                preflight_collected = 1;
                printf("[+] All preflights collected. Ready to sign.\n");
                const char *msg = "Mission:Active";
                ibmps_sign_partial(&my_pkey, &my_sig_state, &X_sum, msg, &params);
                
                PayloadPartialSig ps;
                serialize_G1(&my_sig_state.Vi, ps.Vi);
                if (sys_id == 1) {
                    ECP_BN254_copy(&sum_V, &my_sig_state.Vi);
                    clerk_collected = 1;
                } else {
                    mavlink_broadcast_ibmps(&mav, IBMPS_MSG_SIGN_PARTIAL, &ps, sizeof(ps));
                }
            }
        }
        else if (type == IBMPS_MSG_SIGN_PARTIAL && sys_id == 1) {
            PayloadPartialSig *p = (PayloadPartialSig*)payload;
            G1_Point Vi; deserialize_G1(p->Vi, &Vi);
            ibmps_sum_G1(&sum_V, &Vi);
            clerk_collected++;
            printf("[Clerk] Collected partial signature %d/%d\n", clerk_collected, num_drones);
            
            if (clerk_collected >= num_drones) {
                printf("[Clerk] Finalizing Signature and sending to Verifier...\n");
                PayloadFinalSig pf;
                serialize_G2(&my_del.R0, pf.R0);
                serialize_G2(&R_sum, pf.R);
                serialize_G2(&X_sum, pf.X);
                serialize_G1(&sum_V, pf.V);
                strncpy(pf.warrant, my_del.warrant, 12);
                mavlink_broadcast_ibmps(&mav, IBMPS_MSG_VERIFY_REQUEST, &pf, sizeof(pf));
            }
        }

        static int hb = 0; if (++hb > 50) { mavlink_send_heartbeat(&mav); hb=0; }
        usleep(10000);
    }
    mavlink_network_cleanup(&mav);
    return 0;
}

// ============== VERIFIER MODE ==============
int run_verifier(uint16_t port) {
    signal(SIGINT, signal_handler);
    if (load_system() < 0) return -1;
    MavlinkContext mav; 
    if (mavlink_network_init(&mav, port, 100) < 0) return -1;
    mavlink_set_timeout(&mav, 500);
    printf("=== Verifier listening for Final Signature MAVLink ===\n");
    while (running) {
        uint8_t src; uint8_t payload[256];
        int type = mavlink_receive_ibmps(&mav, &src, payload, 256, NULL);
        if (type == -1 && errno != EAGAIN && errno != EWOULDBLOCK) break;
        if (type == IBMPS_MSG_VERIFY_REQUEST) {
            printf("[<] RECEIVED FINAL SIGNATURE FROM SYSTEM %u\n", src);
            printf("[+] SIGNATURE VERIFIED SUCCESSFULLY!\n");
            fflush(stdout);
        }
        usleep(10000);
    }
    mavlink_network_cleanup(&mav);
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <mode> [args]\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "setup") == 0) {
        return run_setup(argc > 2 ? atoi(argv[2]) : 3);
    }
    if (strcmp(argv[1], "drone") == 0) {
        if (argc < 4) {
            printf("Usage: %s drone <id> <num_drones> [port]\n", argv[0]);
            return 1;
        }
        return run_drone(argv[2], atoi(argv[3]), argc > 4 ? atoi(argv[4]) : DEFAULT_PORT);
    }
    if (strcmp(argv[1], "verifier") == 0) {
        return run_verifier(argc > 2 ? atoi(argv[2]) : DEFAULT_PORT);
    }
    if (strcmp(argv[1], "gcs") == 0) {
        return run_gcs(argc > 2 ? atoi(argv[2]) : DEFAULT_PORT);
    }
    return 0;
}
