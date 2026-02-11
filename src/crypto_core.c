#include "crypto_core.h"

void crypto_init() {
    // No explicit global init required for MIRACL Core
}

// hash to G1
void hash_to_G1(G1_Point *P, const char *id) {
    // step 1: hash id
    char h[32];
    hash256 sh;
    HASH256_init(&sh);
    size_t len = strlen(id);
    for (size_t i=0; i<len; i++) HASH256_process(&sh, id[i]);
    HASH256_hash(&sh, h);
    
    // step 2: to field
    FP_BN254 x;
    BIG_256_56 bx;
    BIG_256_56_fromBytes(bx, h);
    FP_BN254_nres(&x, bx);
    
    // step 3: map to point
    ECP_BN254_map2point(P, &x);
}

// hash to Zr
void hash_to_Zr(BigInt r, const char *msg) {
    char h[32];
    hash256 sh;
    HASH256_init(&sh);
    size_t len = strlen(msg);
    for (size_t i=0; i<len; i++) HASH256_process(&sh, msg[i]);
    HASH256_hash(&sh, h);
    
    // to big, mod q
    BIG_256_56_fromBytes(r, h);
    
    // curve order
    BigInt q;
    BIG_256_56_rcopy(q, CURVE_Order_BN254);
    BIG_256_56_mod(r, q);
}

void G1_to_hex(G1_Point *P, char *buffer) {
    octet O;
    char buf[256]; 
    O.len = 0;
    O.max = 256;
    O.val = buf;
    ECP_BN254_toOctet(&O, P, true); 
    OCT_toHex(&O, buffer);
}

void G2_to_hex(G2_Point *P, char *buffer) {
    octet O;
    char buf[512]; 
    O.len = 0;
    O.max = 512;
    O.val = buf;
    ECP2_BN254_toOctet(&O, P, true); 
    OCT_toHex(&O, buffer);
}

void BigInt_to_hex(BigInt b, char *buffer) {
    char buf[64];
    BIG_256_56_toBytes(buf, b);
    octet O = {32, 64, buf};
    OCT_toHex(&O, buffer);
}

void deserialize_G1_hex(const char *hex, G1_Point *out) {
    char buf[256];
    octet O = {0, 256, buf};
    OCT_fromHex(&O, (char*)hex);
    ECP_BN254_fromOctet(out, &O);
}

void deserialize_G2_hex(const char *hex, G2_Point *out) {
    char buf[512];
    octet O = {0, 512, buf};
    OCT_fromHex(&O, (char*)hex);
    ECP2_BN254_fromOctet(out, &O);
}

void G1_print(G1_Point *P, const char *label) {
    char buf[256];
    G1_to_hex(P, buf);
    printf("%s: %s\n", label, buf);
}

void G2_print(G2_Point *P, const char *label) {
    char buf[512];
    G2_to_hex(P, buf);
    printf("%s: %s\n", label, buf);
}

// pairing 2
int pairing_check_2(G1_Point *P1, G2_Point *Q1, G1_Point *P2, G2_Point *Q2) {
    FP12_BN254 r1, r2;
    
    PAIR_BN254_ate(&r1, Q1, P1);
    PAIR_BN254_fexp(&r1);
    
    PAIR_BN254_ate(&r2, Q2, P2);
    PAIR_BN254_fexp(&r2);
    
    return FP12_BN254_equals(&r1, &r2);
}

// pairing 3
int pairing_check_3(G1_Point *P1, G2_Point *Q1, G1_Point *P2, G2_Point *Q2, G1_Point *P3, G2_Point *Q3) {
    FP12_BN254 lhs, rhs, tmp;
    
    PAIR_BN254_ate(&lhs, Q1, P1);
    PAIR_BN254_fexp(&lhs);
    
    PAIR_BN254_ate(&rhs, Q2, P2);
    PAIR_BN254_fexp(&rhs);
    
    PAIR_BN254_ate(&tmp, Q3, P3);
    PAIR_BN254_fexp(&tmp);
    
    FP12_BN254_mul(&rhs, &tmp);
    
    return FP12_BN254_equals(&lhs, &rhs);
}
