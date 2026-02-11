/**
 * Unit test for IBMPS cryptographic operations.
 * Tests the full flow: Setup -> KeyGen -> Delegation -> ProxyKey -> Sign -> Verify
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ibmps.h"

#define TEST_PASS "\033[32mPASS\033[0m"
#define TEST_FAIL "\033[31mFAIL\033[0m"

int main() {
    printf("=== IBMPS Cryptographic Unit Tests ===\n\n");
    
    // Initialize system parameters
    SystemParams params;
    printf("[1] Initializing system parameters... ");
    ibmps_init(&params);
    printf("%s\n", TEST_PASS);
    
    // Generate master secret (simulating KGC's role)
    csprng RNG;
    char raw[100];
    srand(time(NULL));
    for(int i=0; i<100; i++) raw[i] = rand();
    RAND_seed(&RNG, 100, raw);
    
    BigInt master_secret, q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_randomnum(master_secret, q, &RNG);
    
    // Recompute P_pub with our known master_secret
    ECP2_BN254_generator(&params.P);
    ECP2_BN254_copy(&params.P_pub, &params.P);
    ECP2_BN254_mul(&params.P_pub, master_secret);
    
    // Generate GCS keys
    UserKeys gcs_keys;
    printf("[2] Generating GCS keys... ");
    ibmps_user_keygen("GCS_0", master_secret, &gcs_keys, &params);
    printf("%s\n", TEST_PASS);
    
    // Generate Drone keys (2 drones)
    UserKeys drone1_keys, drone2_keys;
    printf("[3] Generating Drone keys... ");
    ibmps_user_keygen("DRONE_1", master_secret, &drone1_keys, &params);
    ibmps_user_keygen("DRONE_2", master_secret, &drone2_keys, &params);
    printf("%s\n", TEST_PASS);
    
    // GCS creates delegation
    Delegation sigma0;
    printf("[4] GCS creating delegation... ");
    ibmps_delegation_gen(&gcs_keys, "AuthorizeDrones:DRONE_1,DRONE_2", &params, &sigma0);
    printf("%s\n", TEST_PASS);
    
    // Verify delegation
    printf("[5] Verifying delegation... ");
    int del_valid = ibmps_verify_delegation(&sigma0, &gcs_keys.Q_ID, &params);
    printf("%s (result=%d)\n", del_valid ? TEST_PASS : TEST_FAIL, del_valid);
    
    // Drones generate proxy keys
    ProxyKey pkey1, pkey2;
    printf("[6] Drones generating proxy keys... ");
    ibmps_proxy_keygen(&drone1_keys, &sigma0, &params, &pkey1);
    ibmps_proxy_keygen(&drone2_keys, &sigma0, &params, &pkey2);
    printf("%s\n", TEST_PASS);
    
    // Verify proxy keys
    printf("[7] Verifying proxy keys... ");
    int pk1_valid = ibmps_verify_proxy_key(&pkey1, &drone1_keys, &gcs_keys.Q_ID, &sigma0, &params);
    int pk2_valid = ibmps_verify_proxy_key(&pkey2, &drone2_keys, &gcs_keys.Q_ID, &sigma0, &params);
    printf("%s (pk1=%d, pk2=%d)\n", (pk1_valid && pk2_valid) ? TEST_PASS : TEST_FAIL, pk1_valid, pk2_valid);
    
    // Sign commit phase
    PartialSigState sig1, sig2;
    printf("[8] Signing commit phase... ");
    ibmps_sign_commit(&params, &sig1);
    ibmps_sign_commit(&params, &sig2);
    printf("%s\n", TEST_PASS);
    
    // Aggregate X
    G2_Point X_sum;
    ECP2_BN254_copy(&X_sum, &sig1.Xi);
    ibmps_sum_G2(&X_sum, &sig2.Xi);
    
    // Partial sign phase
    printf("[9] Signing partial phase... ");
    const char *message = "Mission:PatrolArea42";
    ibmps_sign_partial(&pkey1, &sig1, &X_sum, message, &params);
    ibmps_sign_partial(&pkey2, &sig2, &X_sum, message, &params);
    printf("%s\n", TEST_PASS);
    
    // Aggregate signature
    Signature final_sig;
    ECP2_BN254_copy(&final_sig.R0, &sigma0.R0);
    strncpy(final_sig.warrant, sigma0.warrant, sizeof(final_sig.warrant));
    
    // R = R1 + R2
    ECP2_BN254_copy(&final_sig.R, &pkey1.Ri);
    ibmps_sum_G2(&final_sig.R, &pkey2.Ri);
    
    // X = X1 + X2
    ECP2_BN254_copy(&final_sig.X, &X_sum);
    
    // V = V1 + V2
    ECP_BN254_copy(&final_sig.V, &sig1.Vi);
    ibmps_sum_G1(&final_sig.V, &sig2.Vi);
    
    // Verify final signature
    printf("[10] Verifying final aggregated signature... ");
    G1_Point *Q_drones[2] = {&drone1_keys.Q_ID, &drone2_keys.Q_ID};
    int sig_valid = ibmps_verify_signature(&final_sig, &gcs_keys.Q_ID, 2, Q_drones, message, &params);
    printf("%s (result=%d)\n", sig_valid ? TEST_PASS : TEST_FAIL, sig_valid);
    
    printf("\n=== Test Summary ===\n");
    if (del_valid && pk1_valid && pk2_valid && sig_valid) {
        printf("All tests \033[32mPASSED\033[0m!\n");
        return 0;
    } else {
        printf("Some tests \033[31mFAILED\033[0m!\n");
        return 1;
    }
}
