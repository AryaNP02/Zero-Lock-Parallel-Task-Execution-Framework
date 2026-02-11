#ifndef IBMPS_H
#define IBMPS_H

#include "crypto_core.h"

// system params
typedef struct {
    G2_Point P;      
    G2_Point P_pub;  
} SystemParams;

// user keys
typedef struct {
    char identity[128];
    G1_Point Q_ID;   
    G1_Point S_ID;   
} UserKeys;

// delegation
typedef struct {
    G2_Point R0;
    G1_Point V0;
    char warrant[128];
} Delegation;

// proxy key
typedef struct {
    G1_Point SU_i;
    G2_Point Ri;
    BigInt ri; 
} ProxyKey;

// partial sig
typedef struct {
    G2_Point Xi; 
    G1_Point Vi; 
    BigInt xi;   
} PartialSigState;

// mavlink payloads

typedef struct {
    uint8_t R0[65];
    uint8_t V0[33];
    char warrant[128];
} PayloadDelegation;

typedef struct {
    uint8_t Ri[65];
    uint8_t Xi[65];
} PayloadPreflight;

typedef struct {
    uint8_t Vi[33];
} PayloadPartialSig;

typedef struct {
    uint8_t R0[65];
    uint8_t R[65];
    uint8_t X[65];
    uint8_t V[33];
    char warrant[12];
} PayloadFinalSig;

// functions
void ibmps_init(SystemParams *params);
void ibmps_user_keygen(const char *id, BigInt master_secret, UserKeys *keys, SystemParams *params);
void ibmps_delegation_gen(UserKeys *gcs_key, const char *warrant, SystemParams *params, Delegation *sigma0);
int  ibmps_verify_delegation(Delegation *sigma0, G1_Point *Q_GCS, SystemParams *params);

void ibmps_proxy_keygen(UserKeys *drone_key, Delegation *sigma0, SystemParams *params, ProxyKey *pkey);
int  ibmps_verify_proxy_key(ProxyKey *pkey, UserKeys *drone_key, G1_Point *Q_GCS, Delegation *sigma0, SystemParams *params);

void ibmps_sign_commit(SystemParams *params, PartialSigState *sig);
void ibmps_sign_partial(ProxyKey *pkey, PartialSigState *sig, G2_Point *X_sum, const char *msg, SystemParams *params);

void ibmps_sum_G1(G1_Point *dest, G1_Point *src);
void ibmps_sum_G2(G2_Point *dest, G2_Point *src);

typedef struct {
    G2_Point R0;
    G2_Point R;
    G2_Point X;
    G1_Point V;
    char warrant[128];
} Signature;

int ibmps_verify_signature(Signature *sig, G1_Point *Q_GCS, int n_drones, G1_Point **Q_drones, const char *msg, SystemParams *params);

// serialization
void serialize_G1(G1_Point *P, uint8_t *out);
void deserialize_G1(uint8_t *in, G1_Point *out);
void serialize_G2(G2_Point *P, uint8_t *out);
void deserialize_G2(uint8_t *in, G2_Point *out);

#endif
