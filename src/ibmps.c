#include "ibmps.h"

// rng helper
static csprng* get_rng() {
    static csprng RNG;
    static int initialized = 0;
    if (!initialized) {
        char raw[100];
        srand(time(NULL));
        for(int i=0; i<100; i++) raw[i] = rand();
        RAND_seed(&RNG, 100, raw);
        initialized = 1;
    }
    return &RNG;
}

// helper: H2(warrant, R0) -> G1
static void H2(const char *warrant, G2_Point *R0, G1_Point *h0) {
    char R0_hex[512];
    G2_to_hex(R0, R0_hex);
    char buffer[4096];
    snprintf(buffer, sizeof(buffer), "%s%s", warrant, R0_hex);
    hash_to_G1(h0, buffer);
}

// helper: H3(message, X) -> G1
static void H3(const char *msg, G2_Point *X, G1_Point *h) {
    char X_hex[512];
    G2_to_hex(X, X_hex);
    char buffer[4096];
    snprintf(buffer, sizeof(buffer), "%s%s", msg, X_hex);
    hash_to_G1(h, buffer);
}

void ibmps_init(SystemParams *params) {
    ECP2_BN254_generator(&params->P);
    BigInt s, q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_randomnum(s, q, get_rng());
    ECP2_BN254_copy(&params->P_pub, &params->P);
    ECP2_BN254_mul(&params->P_pub, s);
}

void ibmps_user_keygen(const char *id, BigInt master_secret, UserKeys *keys, SystemParams *params) {
    strncpy(keys->identity, id, sizeof(keys->identity)-1);
    hash_to_G1(&keys->Q_ID, id);
    ECP_BN254_copy(&keys->S_ID, &keys->Q_ID);
    ECP_BN254_mul(&keys->S_ID, master_secret);
}

void ibmps_delegation_gen(UserKeys *gcs_key, const char *warrant, SystemParams *params, Delegation *sigma0) {
    BigInt r0, q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_randomnum(r0, q, get_rng());
    ECP2_BN254_copy(&sigma0->R0, &params->P);
    ECP2_BN254_mul(&sigma0->R0, r0);
    G1_Point h0;
    strncpy(sigma0->warrant, warrant, sizeof(sigma0->warrant)-1);
    H2(warrant, &sigma0->R0, &h0);
    ECP_BN254_copy(&sigma0->V0, &h0);
    ECP_BN254_mul(&sigma0->V0, r0);
    ECP_BN254_add(&sigma0->V0, &gcs_key->S_ID);
}

int ibmps_verify_delegation(Delegation *sigma0, G1_Point *Q_GCS, SystemParams *params) {
    G1_Point h0;
    H2(sigma0->warrant, &sigma0->R0, &h0);
    return pairing_check_3(
        &sigma0->V0, &params->P,
        Q_GCS, &params->P_pub,
        &h0, &sigma0->R0
    );
}

void ibmps_proxy_keygen(UserKeys *drone_key, Delegation *sigma0, SystemParams *params, ProxyKey *pkey) {
    BigInt q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_randomnum(pkey->ri, q, get_rng());
    ECP2_BN254_copy(&pkey->Ri, &params->P);
    ECP2_BN254_mul(&pkey->Ri, pkey->ri);
    G1_Point h0;
    H2(sigma0->warrant, &sigma0->R0, &h0);
    ECP_BN254_copy(&pkey->SU_i, &h0);
    ECP_BN254_mul(&pkey->SU_i, pkey->ri);
    ECP_BN254_add(&pkey->SU_i, &drone_key->S_ID);
    ECP_BN254_add(&pkey->SU_i, &sigma0->V0);
}

int ibmps_verify_proxy_key(ProxyKey *pkey, UserKeys *drone_key, G1_Point *Q_GCS, Delegation *sigma0, SystemParams *params) {
    G1_Point h0;
    H2(sigma0->warrant, &sigma0->R0, &h0);
    G1_Point Q_sum;
    ECP_BN254_copy(&Q_sum, Q_GCS);
    ECP_BN254_add(&Q_sum, &drone_key->Q_ID);
    G2_Point R_sum;
    ECP2_BN254_copy(&R_sum, &sigma0->R0);
    ECP2_BN254_add(&R_sum, &pkey->Ri);
    return pairing_check_3(
        &pkey->SU_i, &params->P,
        &Q_sum, &params->P_pub,
        &h0, &R_sum
    );
}

void ibmps_sign_commit(SystemParams *params, PartialSigState *sig) {
    BigInt q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_randomnum(sig->xi, q, get_rng());
    ECP2_BN254_copy(&sig->Xi, &params->P);
    ECP2_BN254_mul(&sig->Xi, sig->xi);
}

void ibmps_sign_partial(ProxyKey *pkey, PartialSigState *sig, G2_Point *X_sum, const char *msg, SystemParams *params) {
    G1_Point h;
    H3(msg, X_sum, &h);
    ECP_BN254_copy(&sig->Vi, &h);
    ECP_BN254_mul(&sig->Vi, sig->xi);
    ECP_BN254_add(&sig->Vi, &pkey->SU_i);
}

int ibmps_verify_signature(Signature *sig, G1_Point *Q_GCS, int n_drones, G1_Point **Q_drones, const char *msg, SystemParams *params) {
    G1_Point Q_total;
    ECP_BN254_copy(&Q_total, Q_GCS);
    BigInt n;
    BIG_256_56_zero(n);
    BIG_256_56_inc(n, n_drones);
    ECP_BN254_mul(&Q_total, n);
    for(int i=0; i<n_drones; i++) {
        ECP_BN254_add(&Q_total, Q_drones[i]);
    }
    G1_Point h;
    H3(msg, &sig->X, &h);
    G1_Point h0;
    H2(sig->warrant, &sig->R0, &h0);
    G2_Point R_total;
    ECP2_BN254_copy(&R_total, &sig->R0);
    ECP2_BN254_mul(&R_total, n);
    ECP2_BN254_add(&R_total, &sig->R);
    FP12_BN254 lhs, rhs, t1, t2;
    PAIR_BN254_ate(&lhs, &params->P, &sig->V);
    PAIR_BN254_fexp(&lhs);
    PAIR_BN254_ate(&rhs, &params->P_pub, &Q_total);
    PAIR_BN254_fexp(&rhs);
    PAIR_BN254_ate(&t1, &sig->X, &h);
    PAIR_BN254_fexp(&t1);
    PAIR_BN254_ate(&t2, &R_total, &h0);
    PAIR_BN254_fexp(&t2);
    FP12_BN254_mul(&rhs, &t1);
    FP12_BN254_mul(&rhs, &t2);
    return FP12_BN254_equals(&lhs, &rhs);
}

void ibmps_sum_G1(G1_Point *dest, G1_Point *src) {
    ECP_BN254_add(dest, src);
}

void ibmps_sum_G2(G2_Point *dest, G2_Point *src) {
    ECP2_BN254_add(dest, src);
}

// serialization
void serialize_G1(G1_Point *P, uint8_t *out) {
    octet O = {0, 256, (char*)out};
    ECP_BN254_toOctet(&O, P, true); // compressed
}

void deserialize_G1(uint8_t *in, G1_Point *out) {
    octet O = {33, 33, (char*)in};
    ECP_BN254_fromOctet(out, &O);
}

void serialize_G2(G2_Point *P, uint8_t *out) {
    octet O = {0, 512, (char*)out};
    ECP2_BN254_toOctet(&O, P, true);
}

void deserialize_G2(uint8_t *in, G2_Point *out) {
    octet O = {65, 65, (char*)in};
    ECP2_BN254_fromOctet(out, &O);
}
