# Identity-Based Multiproxy Signature for Internet of Drones

## Implementation Overview

This project is a complete Python implementation of the **IBMPS (Identity-Based Multiproxy Signature)** cryptographic protocol, providing a distributed drone swarm communication framework where multiple drones collaboratively sign emergency messages using cryptographic delegation and signature aggregation—secured by bilinear pairings and Identity-Based Cryptography.

---

## 🎯 What This Implementation Does

This project demonstrates a **real-world IoD (Internet of Drones) scenario** where:

1. **Ground Control Station (GCS)** delegates signing authority to a swarm of drones
2. **Drones** autonomously detect emergencies and collaboratively generate signatures
3. **Verifier (Base Station)** cryptographically validates the authenticity of emergency messages
4. All communication happens **peer-to-peer** between drones without requiring GCS during flight

### Key Scenario
Multiple drones patrolling an area detect an emergency (e.g., person in distress). Instead of communicating back to distant GCS, they:
- Independently generate partial signatures using pre-loaded delegation
- Collaborate via P2P to aggregate signatures
- Send one compact signature to nearest base station for immediate response

---

## 📁 Project Structure

```
├── drone_swarm.py        # Core implementation (IBMPS protocol + P2P networking)
├── setup_system.py       # KGC setup: generates params.json and keys.json
├── launch_drones.sh      # Automated launcher (spawns all drones in Konsole tabs)
├── params.json           # System parameters (P, P_pub, master_secret) [generated]
├── keys.json             # Identity-based keys for GCS and drones [generated]
└── readme.md             # This file
```

### File Details

#### **drone_swarm.py** 
Complete implementation containing four main classes:

1. **IBMPS Class**: Full cryptographic protocol implementation
   - `setup()`: Initialize pairing groups (SS512 curve)
   - `user_key_gen()`: Generate identity-based key pairs
   - `del_gen()`: Create delegation from GCS to drones
   - `proxy_key_gen()`: Generate proxy signing keys with random values
   - `partial_sign()`: Each drone creates partial signature
   - `aggregate_signature()`: Clerk combines partial signatures
   - `verify()`: Verifier checks final multiproxy signature

2. **P2PNode Class**: Peer-to-peer networking layer
   - Socket-based communication between drones
   - Broadcast and point-to-point messaging
   - Handles: Ri exchange, Xi exchange, partial signature transmission

3. **Drone Class**: Individual drone entity
   - Loads keys from keys.json
   - Verifies delegation from GCS
   - Generates proxy signing key (SU_i = ri·h0 + S_ID_i + V0)
   - Participates in collaborative signing
   - Drone 0 acts as **Clerk** (aggregates signatures)

4. **Verifier Class**: Base station verification server
   - Listens on port 9100
   - Receives aggregated signatures from Clerk
   - Verifies using equation: e(P,V) = e(P_pub, n·Q0 + Σ Qi) · e(X,h) · e(R + n·R0, h0)
   - Sends validation response back to Clerk

#### **setup_system.py**
Key Generation Center (KGC) simulation:
- Generates bilinear pairing parameters (SS512 curve)
- Creates master secret `s` and public key `P_pub = s·P`
- Generates identity-based keys for:
  - **GCS**: Original signer (Q_ID_0, S_ID_0)
  - **Drones**: Proxy signers (Q_ID_i, S_ID_i) for i ∈ {0, 1, ..., n-1}
- Saves to `params.json` and `keys.json`

#### **launch_drones.sh**
Automation script for running the complete system:
- Cleans up occupied ports (9000-9100 range)
- Opens Konsole with multiple tabs
- Launches Verifier + all drones in synchronized order
- Provides graceful shutdown on Ctrl+C

---

## 🔐 Cryptographic Protocol

This implementation follows the paper's IBMPS scheme exactly:

### 1. Setup (KGC)
```
Input: Security parameter 1^k
Output: params = (G1, G2, q, e, P, P_pub, H1, H2, H3), master secret s

- Choose groups G1, G2 of prime order q
- Select generator P ∈ G1
- Choose master secret s ∈ Zq*
- Compute P_pub = s·P
```

### 2. User-Key-Gen (KGC → User)
```
Input: identity IDj
Output: Public key Q_IDj, Private key S_IDj

- Q_IDj = H1(IDj)
- S_IDj = s·Q_IDj
```

### 3. Del-Gen (GCS → Drones)
```
Input: GCS private key S_ID0, warrant w, proxy identities {IDi}
Output: Delegation σ0 = (R0, V0)

- Choose random r0 ∈ Zq*
- R0 = r0·P
- h0 = H2(w, R0)
- V0 = r0·h0 + S_ID0

Verification: e(P, V0) = e(P_pub, Q_ID0) · e(R0, h0)
```

### 4. Proxy-Key-Gen (Each Drone)
```
Input: Private key S_IDi, delegation σ0
Output: Proxy signing key SU_i, public proxy key Ri

- Choose random ri ∈ Zq*  [CRITICAL: prevents private key exposure]
- Ri = ri·P
- SU_i = ri·h0 + S_IDi + V0

Verification: e(P, SU_i) = e(P_pub, Q_ID0 + Q_IDi) · e(R0 + Ri, h0)
```

### 5. Multiproxy-Sign (Collaborative Signing)

**Phase A: Each Drone Generates Partial Signature**
```
Input: Message m, proxy signing key SU_i
Output: Partial signature (Xi, Vi)

- Choose random xi ∈ Zq*
- Xi = xi·P
- Broadcast Xi to all drones
- Compute X = Σ Xi (sum of all)
- h = H3(m, X)
- Vi = xi·h + SU_i

Verification: e(P, Vi) = e(P_pub, Q_ID0 + Q_IDi) · e(Xi, h) · e(R0 + Ri, h0)
```

**Phase B: Clerk Aggregates**
```
Input: All partial signatures {(Xi, Vi, Ri)}
Output: Final signature σ = (R0, R, X, V)

- Verify each partial signature
- R = Σ Ri
- X = Σ Xi
- V = Σ Vi
```

### 6. Multiproxy-Ver (Verifier)
```
Input: Signature σ, message m, identities {IDj}
Output: 1 (valid) or 0 (invalid)

- Check message conforms to warrant
- Check proxy signers are authorized
- Verify: e(P, V) = e(P_pub, n·Q_ID0 + Σ Q_IDi) · e(X, h) · e(R + n·R0, h0)
```

---

## ⚙️ Setup & Installation

### Prerequisites

**System Requirements:**
- Linux (Ubuntu/Debian tested)
- Python 3.7+
- Konsole terminal (for automated launcher)

**Install Dependencies:**

```bash
# Install system packages
sudo apt update
sudo apt install python3-venv python3-pip konsole

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Charm-Crypto (bilinear pairings library)
pip install charm-crypto
```

### Step 1: Generate System Parameters

**IMPORTANT:** Run this before starting drones!

```bash
python3 setup_system.py <number_of_drones>
```

Example for 3 drones:
```bash
python3 setup_system.py 3
```

This will:
- ✅ Generate `params.json` (P, P_pub, master_secret)
- ✅ Generate `keys.json` (GCS + Drone keys)
- ✅ Verify all keys cryptographically
- ✅ Display summary of generated identities

**Verify Setup:**
```bash
ls -lh params.json keys.json
# Should show both files (~200-300 bytes and ~1-2 KB)
```

---

## 🚀 Running the System

### Automated Launch (Recommended)

```bash
# Make launcher executable
chmod +x launch_drones.sh

# Launch entire swarm (replace 3 with your drone count)
./launch_drones.sh 3
```

This opens **one Konsole window** with tabs for:
- **Verifier** (Base Station)
- **Drone_0** (Clerk) - Aggregates signatures
- **Drone_1, Drone_2, ...** (Proxy Signers)

### Manual Launch (Alternative)

If you prefer separate terminals:

**Terminal 1 - Verifier:**
```bash
source venv/bin/activate
python3 drone_swarm.py base
```

**Terminal 2 - Drone 0 (Clerk):**
```bash
source venv/bin/activate
python3 drone_swarm.py 0
```

**Terminal 3 - Drone 1:**
```bash
source venv/bin/activate
python3 drone_swarm.py 1
```

**Terminal 4 - Drone 2:**
```bash
source venv/bin/activate
python3 drone_swarm.py 2
```

---


## 🔬 Technical Implementation Details

### Bilinear Pairing Group
- **Curve:** SS512 (symmetric pairing, 512-bit security)
- **Groups:** G1, G2 of prime order q
- **Pairing:** e: G1 × G1 → G2

### Hash Functions
- **H1:** {0,1}* → G1 (identity to elliptic curve point)
- **H2:** {0,1}* × G1 → G1 (warrant hash)
- **H3:** {0,1}* × G1 → G1 (message hash)

### Network Architecture
- **Protocol:** TCP sockets
- **Drone Ports:** 9000 + drone_id (e.g., Drone 0 = 9000, Drone 1 = 9001)
- **Verifier Port:** 9100
- **Communication:** localhost (simulation) - easily extensible to actual IPs

### Security Properties (Proven in Paper)[Reference Below]

✅ **Type I Security:** Unforgeability against malicious proxy signers  
✅ **Type II Security:** Unforgeability against malicious original signer  
✅ **Proxy Key Exposure Resistance:** Random ri prevents S_IDi recovery  
✅ **CDH Assumption:** Security proven under Computational Diffie-Hellman  
✅ **Random Oracle Model:** Hash functions modeled as random oracles

### Key Innovation: Random Proxy Signing Key

Unlike previous schemes that use `SU_i = S_IDi + V0`, this implementation uses:

```python
SU_i = ri·h0 + S_IDi + V0
```

Where `ri` is a **random value** chosen by each drone. This prevents:
- **Proxy Key Exposure Attack:** If adversary obtains SU_i, they cannot recover S_IDi
- **Delegation Reuse Attack:** Each delegation uses independent randomness

---

## 📊 Implementation Analysis

### Computation Costs (per operation)

| Phase | Operations | Who Performs |
|-------|-----------|--------------|
| Del-Gen | 1M + 1M | GCS |
| Del-Ver | 3P | Each Drone |
| Proxy-Key-Gen | 2M | Each Drone |
| Partial-Sign | 2M | Each Drone |
| Partial-Ver | 4P | Clerk |
| Aggregate | (n-1)A | Clerk |
| Final-Ver | 4P | Verifier |

**Legend:** M = scalar multiplication, P = pairing, A = point addition, n = number of drones

### Performance Highlights

- **Partial Signature Generation:** Only 1 scalar multiplication + 1 addition
- **No Bilinear Pairings** during signing (pairings only for verification)
- **Constant-Size Signature:** Size independent of number of signers
- **Parallelizable:** All drones compute partial signatures simultaneously


---

## 🛠️ Port Management

### Automatic Cleanup

The launcher script automatically frees ports before starting:
```bash
# Cleans TCP/UDP ports in ranges:
5000-5099, 6000-6099, 7000-7099, 8000-8099
```

### Manual Cleanup (if needed)

```bash
# Kill specific port
sudo fuser -k 9000/tcp

# Kill port range
sudo fuser -k 9000-9010/tcp
```

---

## 🐛 Troubleshooting

### "ERROR: params.json not found!"
**Solution:** Run setup first:
```bash
python3 setup_system.py 3
```

### "ERROR: keys.json not found!"
**Solution:** Run setup to generate all keys:
```bash
python3 setup_system.py 3
```

### "Key verification FAILED!"
**Solution:** Delete old files and regenerate:
```bash
rm params.json keys.json
python3 setup_system.py 3
```

### Ports already in use
**Solution:** Use manual cleanup or restart launcher:
```bash
sudo fuser -k 9000-9100/tcp
./launch_drones.sh 3
```

### Konsole not found
**Solution:** Install Konsole or use manual terminal launch:
```bash
sudo apt install konsole
```

### Drones not receiving messages
**Solution:** Check firewall (for local simulation, usually not an issue):
```bash
sudo ufw allow 9000:9100/tcp
```

---

## 🔍 Code Structure Deep Dive

### IBMPS Class Methods

```python
class IBMPS:
    def __init__(self)                           # Load params.json
    def H1(identity: str) -> G1                   # Hash identity to curve point
    def H2(warrant: str, R0) -> G1                # Hash warrant
    def H3(message: str, X) -> G1                 # Hash message
    def user_key_gen(identity: str)               # Generate Q_ID, S_ID
    def verify_user_key(Q_ID, S_ID, identity)     # Check key validity
    def del_gen(S_0, warrant, proxy_ids)          # Create delegation
    def verify_delegation(sigma_0, Q_0)           # Verify delegation
    def proxy_key_gen(S_i, sigma_0)               # Generate SU_i, Ri
    def verify_proxy_key(SU_i, Ri, Q_i, Q_0, σ0)  # Verify proxy key
    def partial_sign(SU_i, xi, X, message)        # Create partial sig
    def verify_partial_signature(...)             # Verify partial sig
    def aggregate_signature(X_list, V_list, ...)  # Combine signatures
    def verify(sigma, message, Q_0, Q_list)       # Final verification
```

### P2PNode Class Methods

```python
class P2PNode:
    def start()                                   # Start P2P server
    def broadcast(msg_type, data)                 # Send to all peers
    def send_to(target_id, msg_type, data)        # Send to specific peer
    def _handle_client(client)                    # Process incoming messages
    def _process_message(msg)                     # Route messages to handlers
    def stop()                                    # Shutdown P2P server
```

### Drone Class Methods

```python
class Drone:
    def start()                                   # Initialize drone
    def load_keys()                               # Load from keys.json
    def receive_delegation(sigma_0)               # Process GCS delegation
    def trigger_emergency(message)                # Initiate signing protocol
    def _on_Ri_received(sender, Ri)               # Handle Ri broadcast
    def _on_Xi_received(sender, Xi, message)      # Handle Xi broadcast
    def _on_partial_sig_received(sender, data)    # Clerk receives partial sig
    def _check_aggregation()                      # Clerk checks if ready
    def _send_to_verifier(sigma, message)         # Clerk sends final sig
```

---

## 🏗️ System Architecture

### High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     SETUP PHASE (Offline)                        │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  Key Generation Center (KGC) - setup_system.py          │  │
│  │                                                           │  │
│  │  • Generates bilinear pairing parameters (SS512)         │  │
│  │  • Creates master secret s                               │  │
│  │  • Computes system public key P_pub = s·P                │  │
│  │  • Generates identity-based keys for all entities        │  │
│  │                                                           │  │
│  │  Outputs: params.json, keys.json                         │  │
│  └──────────────────────────────────────────────────────────┘  │
│                              │                                   │
│                              ▼                                   │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │              Ground Control Station (GCS)                │  │
│  │                                                           │  │
│  │  • Receives private key S_ID_0 from KGC                   │  │
│  │  • Creates delegation σ₀ = (R₀, V₀) with warrant w       │  │
│  │  • Distributes delegation to all drones                   │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                   OPERATIONAL PHASE (Online)                     │
│                                                                  │
│  ┌────────────┐      ┌────────────┐      ┌────────────┐        │
│  │  Drone 0   │◄────►│  Drone 1   │◄────►│  Drone 2   │        │
│  │  (Clerk)   │      │            │      │            │        │
│  │            │      │            │      │            │        │
│  │  Port 9000 │      │  Port 9001 │      │  Port 9002 │        │
│  └─────┬──────┘      └─────┬──────┘      └─────┬──────┘        │
│        │                   │                   │                │
│        └───────────────────┴───────────────────┘                │
│                            │                                     │
│                    P2P Communication                             │
│                  (TCP Socket Based)                              │
│                            │                                     │
│        ┌───────────────────┴───────────────────┐                │
│        │                                       │                │
│        │  1. Emergency detected                │                │
│        │  2. Broadcast Rᵢ values               │                │
│        │  3. Broadcast Xᵢ values               │                │
│        │  4. Generate partial signatures Vᵢ    │                │
│        │  5. Clerk aggregates: V = Σ Vᵢ       │                │
│        │                                       │                │
│        └───────────────────────────────────────┘                │
│                            │                                     │
│                            ▼                                     │
│        ┌───────────────────────────────────────┐                │
│        │         Verifier (Base Station)       │                │
│        │                                        │                │
│        │  • Receives final signature σ          │                │
│        │  • Verifies using bilinear pairings    │                │
│        │  • Sends validation response           │                │
│        │                                        │                │
│        │  Port 9100                             │                │
│        └────────────────────────────────────────┘                │
└─────────────────────────────────────────────────────────────────┘
```

### Component Interaction Flow

```
┌──────────┐         ┌──────────┐         ┌──────────┐         ┌──────────┐
│   KGC    │         │   GCS    │         │  Drones  │         │ Verifier │
│(setup.py)│         │(simul.)  │         │(swarm.py)│         │(swarm.py)│
└────┬─────┘         └────┬─────┘         └────┬─────┘         └────┬─────┘
     │                    │                    │                    │
     │ 1. Setup()         │                    │                    │
     │───────────────────►│                    │                    │
     │                    │                    │                    │
     │ 2. User-Key-Gen()  │                    │                    │
     │◄───────────────────┤                    │                    │
     │                    │                    │                    │
     │                    │ 3. Del-Gen(σ₀)     │                    │
     │                    │───────────────────►│                    │
     │                    │                    │                    │
     │                    │                    │ 4. Proxy-Key-Gen() │
     │                    │                    │─────────┐          │
     │                    │                    │◄────────┘          │
     │                    │                    │                    │
     │                    │                    │ 5. Broadcast Rᵢ    │
     │                    │                    │◄──────►│           │
     │                    │                    │                    │
     │                    │ 6. Emergency!      │                    │
     │                    │                    │                    │
     │                    │                    │ 7. Broadcast Xᵢ    │
     │                    │                    │◄──────►│           │
     │                    │                    │                    │
     │                    │                    │ 8. Partial-Sign()  │
     │                    │                    │─────────┐          │
     │                    │                    │◄────────┘          │
     │                    │                    │                    │
     │                    │                    │ 9. Send to Clerk   │
     │                    │                    │────────►│          │
     │                    │                    │         │          │
     │                    │                    │ 10. Aggregate()    │
     │                    │                    │─────────┐          │
     │                    │                    │◄────────┘          │
     │                    │                    │                    │
     │                    │                    │ 11. Send σ         │
     │                    │                    │───────────────────►│
     │                    │                    │                    │
     │                    │                    │                    │ 12. Verify()
     │                    │                    │                    │──────┐
     │                    │                    │                    │◄─────┘
     │                    │                    │                    │
     │                    │                    │ 13. Response       │
     │                    │                    │◄───────────────────│
     │                    │                    │                    │
```

### Data Flow Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      params.json (System)                        │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  • Pairing Group: SS512                                  │  │
│  │  • Generator: P ∈ G₁                                      │  │
│  │  • Public Key: P_pub = s·P                                │  │
│  │  • Master Secret: s (for simulation only)                 │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                    keys.json (Identities)                        │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  GCS:                                                     │  │
│  │    • Q_ID_0 = H₁("GCS")                                   │  │
│  │    • S_ID_0 = s·Q_ID_0                                    │  │
│  │                                                           │  │
│  │  Drone_000 through Drone_NNN:                            │  │
│  │    • Q_ID_i = H₁("Drone_i")                               │  │
│  │    • S_ID_i = s·Q_ID_i                                    │  │
│  └──────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Runtime Data (In-Memory)                       │
│                                                                  │
│  Delegation σ₀:                                                  │
│    • R₀ = r₀·P                                                   │
│    • V₀ = r₀·h₀ + S_ID_0                                         │
│    • warrant w (contains: identities, validity, scope)           │
│                                                                  │
│  Each Drone's Proxy Signing Key:                                │
│    • Rᵢ = rᵢ·P                                                   │
│    • SU_i = rᵢ·h₀ + S_ID_i + V₀                                  │
│                                                                  │
│  Partial Signatures:                                             │
│    • Xᵢ = xᵢ·P                                                   │
│    • Vᵢ = xᵢ·h + SU_i                                            │
│                                                                  │
│  Final Signature σ:                                              │
│    • R = Σ Rᵢ                                                   │
│    • X = Σ Xᵢ                                                   │
│    • V = Σ Vᵢ                                                   │
└─────────────────────────────────────────────────────────────────┘
```

### Network Architecture

```
┌────────────────────────────────────────────────────────────────┐
│                    Localhost Network (Simulation)               │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐        │
│  │   Drone 0    │  │   Drone 1    │  │   Drone 2    │        │
│  │              │  │              │  │              │        │
│  │ 127.0.0.1    │  │ 127.0.0.1    │  │ 127.0.0.1    │        │
│  │ Port: 9000   │  │ Port: 9001   │  │ Port: 9002   │        │
│  │              │  │              │  │              │        │
│  │ P2PNode:     │  │ P2PNode:     │  │ P2PNode:     │        │
│  │  - Server    │  │  - Server    │  │  - Server    │        │
│  │  - Client    │  │  - Client    │  │  - Client    │        │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘        │
│         │                 │                 │                 │
│         └─────────────────┴─────────────────┘                 │
│                           │                                    │
│                   TCP Connections                              │
│                   (JSON Messages)                              │
│                           │                                    │
│         ┌─────────────────┴─────────────────┐                 │
│         │                                   │                 │
│  ┌──────▼───────┐                           │                 │
│  │   Verifier   │                           │                 │
│  │              │                           │                 │
│  │ 127.0.0.1    │                           │                 │
│  │ Port: 9100   │                           │                 │
│  │              │                           │                 │
│  │ TCP Server   │                           │                 │
│  └──────────────┘                           │                 │
│                                             │                 │
└─────────────────────────────────────────────┴──────────────────┘
```


---

## 📚 References

**Primary Paper:**
```
Young Ah Shin, Ik Rae Jeong, Jin Wook Byun. 
"Identity-Based Multiproxy Signature With Proxy Signing Key for Internet of Drones." 
IEEE Internet of Things Journal, Vol. 11, No. 3, February 2024, pp. 4191-4205.
DOI: 10.1109/JIOT.2023.3300299
```

**Related Standards:**
- Bilinear Pairings: BN curves, SS curves
- Identity-Based Cryptography: Shamir (1984), Boneh-Franklin (2001)
- Proxy Signatures: Mambo et al. (1996)

**Cryptographic Libraries:**
- Charm-Crypto: https://github.com/JHUISI/charm
- PBC Library: https://crypto.stanford.edu/pbc/





## 💡 Key Takeaways

✅ **Peer-to-Peer Architecture:** Drones communicate directly  
✅ **Distributed Signing:** No central authority during flight  
✅ **Provably Secure:** Based on CDH assumption  

---

## 📚 Reference
The cryptographic scheme implemented in this project is taken from:
Young Ah Shin, Ik Rae Jeong, and Jin Wook Byun, "Identity-Based Multiproxy Signature With Proxy Signing Key for Internet of Drones," IEEE Internet of Things Journal, vol. 11, no. 3, pp. 4191–4205, February 2024.
DOI: 10.1109/JIOT.2023.3300299

