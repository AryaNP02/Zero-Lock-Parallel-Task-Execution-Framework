#!/usr/bin/env python3
"""
IBMPS System Setup - Generates shared public parameters
Run this FIRST before starting any drones or verifier
"""

import json
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1

def setup_system(total_drones=5):
    """
    Generate system parameters and keys for all entities
    This simulates the KGC (Key Generation Center) setup phase
    """
    print("="*70)
    print("IBMPS SYSTEM SETUP - Key Generation Center (KGC)")
    print("="*70)
    
    # Initialize pairing group
    group = PairingGroup('SS512')
    
    # Step 1: Generate system parameters
    print("\n[KGC] Step 1: Generating system parameters...")
    P = group.random(G1)  # Generator
    s = group.random(ZR)  # Master secret
    P_pub = s * P         # System public key
    
    print(f"[KGC] ✓ Generator P generated")
    print(f"[KGC] ✓ Master secret s generated (kept secret)")
    print(f"[KGC] ✓ System public key P_pub = s·P computed")
    
    # Serialize public parameters
    params = {
        'group': 'SS512',
        'P': group.serialize(P).hex(),
        'P_pub': group.serialize(P_pub).hex(),
        'master_secret': group.serialize(s).hex()  # Only for simulation
    }
    
    # Save to file
    with open('params.json', 'w') as f:
        json.dump(params, f, indent=4)
    
    print(f"[KGC] ✓ Public parameters saved to 'params.json'")
    
    # Step 2: Generate keys for all entities
    print(f"\n[KGC] Step 2: Generating keys for {total_drones + 1} entities...")
    
    keys = {}
    
    # GCS (original signer) key
    identity = "GCS"
    Q_ID = group.hash(identity, G1)
    S_ID = s * Q_ID
    keys[identity] = {
        'identity': identity,
        'Q_ID': group.serialize(Q_ID).hex(),
        'S_ID': group.serialize(S_ID).hex()
    }
    print(f"[KGC] ✓ Generated keys for {identity}")
    
    # Drone keys
    for i in range(total_drones):
        identity = f"Drone_{i:03d}"
        Q_ID = group.hash(identity, G1)
        S_ID = s * Q_ID
        keys[identity] = {
            'identity': identity,
            'Q_ID': group.serialize(Q_ID).hex(),
            'S_ID': group.serialize(S_ID).hex()
        }
        print(f"[KGC] ✓ Generated keys for {identity}")
    
    # Save keys to file
    with open('keys.json', 'w') as f:
        json.dump(keys, f, indent=4)
    
    print(f"[KGC] ✓ All keys saved to 'keys.json'")
    
    print("\n" + "="*70)
    print("SETUP COMPLETE!")
    print("="*70)
    print("\nNext steps:")
    print("1. Start the verifier: python3 drone_swarm.py base")
    print(f"2. Start {total_drones} drones in separate terminals:")
    for i in range(total_drones):
        print(f"   Terminal {i+1}: python3 drone_swarm.py {i}")
    print("\n" + "="*70)

if __name__ == "__main__":
    import sys
    total_drones = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    setup_system(total_drones)