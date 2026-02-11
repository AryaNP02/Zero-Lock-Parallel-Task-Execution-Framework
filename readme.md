#   Identity-Based Multiproxy Signature for Internet of Drones

## Implementation Overview

This project is a high-performance C implementation of the **IBMPS (Identity-Based Multiproxy Signature)** cryptographic protocol. It provides a distributed drone swarm communication framework where multiple drones collaboratively sign emergency messages using cryptographic delegation and signature aggregation.

The system is built on:
- **MIRACL Core**: For efficient Identity-Based Cryptography (BN254 Pairing-Friendly Curve).
- **MAVLink v2.0**: For robust, industry-standard UAV communication.
- **UDP Broadcast**: For decentralized, peer-to-peer swarm networking.

## Features


- **Distributed Signing**: No single point of failure; drones collaboratively generate signatures.
- **MAVLink Integration**: Uses `ENCAPSULATED_DATA` messages to transport cryptographic payloads over standard UAV protocols.
- **High Performance**: Written in C for minimal overhead and low latency.
- **Binary Serialization**: Efficient packed binary formats for keys and parameters.

## System Architecture

### 1. Key Generation Center (KGC)
- Trusted entity (run once offline).
- Generates system parameters (Master Secret, Public Params).
- Generates Identity-Based Private Keys for the GCS and all Drones.
- Outputs `params.bin` and `keys.bin`.

### 2. Ground Control Station (GCS)
- The "Original Signer".
- Creates a cryptographic **Delegation** (Warrant) authorizing the swarm to sign on its behalf.
- Broadcasts the Delegation to the swarm.

### 3. Drone Swarm (Proxy Signers)
- **Proxy Key Generation**: Each drone combines its private key with the delegation to create a unique Proxy Key.
- **Collaborative Signing**:
    - **Preflight**: Drones exchange `Ri` and `Xi` commitments.
    - **Partial Sign**: Each drone generates a partial signature `Vi`.
    - **Aggregation**: A designated drone (Clerk, usually DRONE_1) aggregates all commitments and partial signatures into a final signature.
- **Verification Request**: The aggregated signature is broadcast to the Verifier.

### 4. Verifier (Base Station)
- Listens for the final signature.
- Validates the signature using Bilinear Pairings to ensure it was authorized by the GCS and signed by the present drones.

## Project Structure

```
.
├── bin/                    # Compiled executables
├── deps/                   # Dependencies
│   ├── mavlink/            # MAVLink v2.0 C headers
│   └── miracl_core/        # MIRACL Core Cryptographic Library
├── include/                # Header files
│   ├── crypto_core.h       # Cryptographic definitions
│   ├── ibmps.h             # IBMPS Protocol definitions
│   ├── mavlink_network.h   # Network abstraction
│   └── utils.h             # Utilities
├── src/                    # Source code
│   ├── main.c              # Entry point (CLI)
│   ├── ibmps.c             # Protocol implementation
│   ├── crypto_core.c       # Crypto wrappers
│   ├── mavlink_network.c   # Networking logic
│   └── utils.c             # Serialization helpers
├── Makefile                # Build script
└── readme.md               # Documentation
```

## Prerequisites

- **GCC Compiler**
- **Make**
- **Linux Environment** (supports `SO_REUSEPORT` for localhost simulation)

## Build Instructions

To build the project, simply run:

```bash
make clean
make all
```

This will create the following executables in `bin/`:
- `bin/drone_swarm`: Main application.
- `bin/test_crypto`: Unit tests for the cryptographic core.

To run the tests:

```bash
./bin/test_crypto
```

## Running the Simulation

The system creates a local mesh network using UDP broadcast on port `14550`. Multiple processes can bind to this port simultaneously to simulate a swarm.

### Step 1: Verification & Setup (KGC)
Generate the system parameters and keys for 3 drones.

```bash
./bin/drone_swarm setup 3
```
*Creates `params.bin` and `keys.bin`.*

### Step 2: Start the Verifier
The verifier listens for the final aggregated signature.

```bash
./bin/drone_swarm verifier
```

### Step 3: Start the Drones
Open separate terminals for each drone. They will wait for a delegation.

**Terminal A (Drone 1 - Clerk):**
```bash
./bin/drone_swarm drone DRONE_1 3
```

**Terminal B (Drone 2):**
```bash
./bin/drone_swarm drone DRONE_2 3
```

**Terminal C (Drone 3):**
```bash
./bin/drone_swarm drone DRONE_3 3
```

### Step 4: Start GCS (Trigger Mission)
The GCS broadcasts the delegation warrant, triggering the signing process.

**Terminal D:**
```bash
./bin/drone_swarm gcs
```

### Expected Flow
1. **GCS** broadcasts `IBMPS_MSG_DELEGATION`.
2. **Drones** receive delegation and generate Proxy Keys.
3. **Drones** broadcast `IBMPS_MSG_PROXY_KEY_REQUEST` (exchanging `Ri`, `Xi`).
4. Once all preflight data is exchanged, **Drones** sign and broadcast `IBMPS_MSG_SIGN_PARTIAL`.
5. **DRONE_1 (Clerk)** aggregates the signatures.
6. **DRONE_1** broadcasts `IBMPS_MSG_VERIFY_REQUEST` (Final Signature).
7. **Verifier** receives the final signature and prints `[+] SIGNATURE VERIFIED SUCCESSFULLY!`.

## Technical Details

### Cryptography
- **Curve**: BN254 (Barreto-Naehrig).
- **Library**: MIRACL Core (embedded in `deps/`).
- **Security**: Based on the Computational Diffie-Hellman (CDH) assumption in random oracle model.

### Networking
- **Protocol**: MAVLink v2.0 over UDP.
- **Message Transport**: All crypto payloads are wrapped in standard `ENCAPSULATED_DATA` (Msg ID 131) messages, ensuring compatibility with standard ground control software (like QGroundControl) which would simply ignore the encapsulated payload if not configured to handle it.
- **Address**: Relies on MAVLink `system_id` to distinguish drones.

## Cryptographic Protocol

The implementation strictly follows the **IBMPS** scheme proposed in the paper (Section V):

### 1. Setup (Key Generation Center)
- **Params**: $P_{pub} = s \cdot P$
- **User Keys**: $Q_{ID_i} = H_1(ID_i)$, $S_{ID_i} = s \cdot Q_{ID_i}$

### 2. Delegation (GCS $\to$ Drones)
- **Input**: Warrant $w$, GCS Private Key $S_{ID_0}$
- **Compute**:
  - $R_0 = r_0 \cdot P$ (where $r_0 \in \mathbb{Z}_q^*$)
  - $h_0 = H_2(w, R_0)$
  - $V_0 = r_0 \cdot h_0 + S_{ID_0}$
- **Output**: Delegation $\sigma_0 = (R_0, V_0)$

### 3. Proxy Key Generation (Each Drone)
*Key Innovation: Uses random $r_i$ to prevent private key exposure.*
- **Input**: Delegation $\sigma_0$, Private Key $S_{ID_i}$
- **Compute**:
  - $R_i = r_i \cdot P$
  - $S_{U_i} = r_i \cdot h_0 + S_{ID_i} + V_0$
- **Output**: Proxy Key $S_{U_i}$, Public Commitment $R_i$

### 4. Partial Signing (Each Drone)
- **Input**: Message $m$, Proxy Key $S_{U_i}$
- **Compute**:
  - $X_i = x_i \cdot P$
  - $h = H_3(m, X)$ where $X = \sum X_i$
  - $V_i = x_i \cdot h + S_{U_i}$
- **Output**: Partial Signature $(X_i, V_i)$

### 5. Verification (Base Station)
- **Input**: Final Signature $\sigma = (w, R_0, R, X, V)$
- **Verify**:
  $$ e(P, V) = e(P_{pub}, n \cdot Q_{ID_0} + \sum Q_{ID_i}) \cdot e(X, h) \cdot e(R + n \cdot R_0, h_0) $$

## Implementation Analysis

### Computation Costs (per operation)

| Phase | Operations | Who Performs |
| :--- | :--- | :--- |
| **Del-Gen** | 1M + 1M | GCS |
| **Del-Ver** | 3P | Each Drone |
| **Proxy-Key-Gen** | 2M | Each Drone |
| **Partial-Sign** | 2M | Each Drone |
| **Partial-Ver** | 4P | Clerk |
| **Aggregate** | (n-1)A | Clerk |
| **Final-Ver** | 4P | Verifier |

> **Legend**: `M` = scalar multiplication, `P` = pairing, `A` = point addition, `n` = number of drones

### Performance Highlights

- **Partial Signature Generation**: Only 1 scalar multiplication + 1 addition.
- **No Bilinear Pairings** during signing (pairings only for verification).
- **Constant-Size Signature**: Size independent of number of signers.
- **Parallelizable**: All drones compute partial signatures simultaneously.

## References

### Research Paper
- **Identity-Based Multiproxy Signature With Proxy Signing Key for Internet of Drones**, *Young Ah Shin, Ik Rae Jeong, Jin Wook Byun*, IEEE Internet of Things Journal, 2024. [DOI: 10.1109/JIOT.2023.3300299]

### Libraries & Modules
- **MIRACL Core**: High-performance cryptographic library for elliptic curve cryptography and pairings. [GitHub](https://github.com/miracl/core)
- **MAVLink**: Lightweight messaging protocol for communicating with drones. [Official Site](https://mavlink.io/en/)

