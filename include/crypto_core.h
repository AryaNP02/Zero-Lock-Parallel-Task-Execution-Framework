#ifndef CRYPTO_CORE_H
#define CRYPTO_CORE_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// miracl
#include "pair_BN254.h"
#include "ecp_BN254.h"
#include "ecp2_BN254.h"
#include "fp12_BN254.h"
#include "big_256_56.h"
#include "randapi.h"

// types
typedef ECP_BN254 G1_Point;
typedef ECP2_BN254 G2_Point;
typedef BIG_256_56 BigInt;

// init
void crypto_init();

// hash
void hash_to_G1(G1_Point *P, const char *id);
void hash_to_Zr(BigInt r, const char *msg);

// point ops
void G1_print(G1_Point *P, const char *label);
void G2_print(G2_Point *P, const char *label);
void G1_to_hex(G1_Point *P, char *buffer);
void G2_to_hex(G2_Point *P, char *buffer);
void BigInt_to_hex(BigInt b, char *buffer);

void deserialize_G1_hex(const char *hex, G1_Point *out);
void deserialize_G2_hex(const char *hex, G2_Point *out);

// pairing
// Returns 1 if LHS == RHS
int pairing_check_2(G1_Point *P1, G2_Point *Q1, G1_Point *P2, G2_Point *Q2);
int pairing_check_3(G1_Point *P1, G2_Point *Q1, G1_Point *P2, G2_Point *Q2, G1_Point *P3, G2_Point *Q3);
int pairing_check_multi(int n, G1_Point **P, G2_Point **Q);

#endif
