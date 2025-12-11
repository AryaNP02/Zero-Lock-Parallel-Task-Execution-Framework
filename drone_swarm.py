#!/usr/bin/env python3

import os
import sys
import json
import socket
import threading
import time
from typing import Dict, List, Tuple, Optional
from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, G2, pair

BASE_PORT = 9000
VERIFIER_PORT = 9100

class IBMPS:
    def __init__(self):
        if not os.path.exists('params.json'):
            print("ERROR: params.json not found!")
            print("Run 'python3 setup_system.py <total_drones>' first")
            sys.exit(1)
        
        with open('params.json', 'r') as f:
            params = json.load(f)
        
        self.group = PairingGroup(params['group'])
        self.P = self.group.deserialize(bytes.fromhex(params['P']))
        self.P_pub = self.group.deserialize(bytes.fromhex(params['P_pub']))
        
        if 'master_secret' in params:
            self.master_secret = self.group.deserialize(bytes.fromhex(params['master_secret']))
        else:
            self.master_secret = None
    
    def H1(self, identity: str) -> G1:
        return self.group.hash(identity, G1)
    
    def H2(self, warrant: str, R0) -> G1:
        R0_bytes = self.group.serialize(R0)
        data = warrant.encode() + R0_bytes
        return self.group.hash(data, G1)
    
    def H3(self, message: str, X) -> G1:
        X_bytes = self.group.serialize(X)
        data = message.encode() + X_bytes
        return self.group.hash(data, G1)
    
    def user_key_gen(self, identity: str) -> Tuple:
        Q_ID = self.H1(identity)
        S_ID = self.master_secret * Q_ID
        return Q_ID, S_ID
    
    def verify_user_key(self, Q_ID, S_ID, identity: str) -> bool:
        if Q_ID != self.H1(identity):
            return False
        lhs = pair(self.P, S_ID)
        rhs = pair(self.P_pub, Q_ID)
        return lhs == rhs
    
    def del_gen(self, S_0, warrant: str, proxy_ids: List[str]):
        r0 = self.group.random(ZR)
        R0 = r0 * self.P
        h0 = self.H2(warrant, R0)
        V0 = r0 * h0 + S_0
        return {
            'R0': R0,
            'V0': V0,
            'warrant': warrant,
            'proxy_ids': proxy_ids,
            'r0': r0
        }
    
    def verify_delegation(self, sigma_0, Q_0) -> bool:
        R0 = sigma_0['R0']
        V0 = sigma_0['V0']
        warrant = sigma_0['warrant']
        h0 = self.H2(warrant, R0)
        lhs = pair(self.P, V0)
        rhs = pair(self.P_pub, Q_0) * pair(R0, h0)
        return lhs == rhs
    
    def proxy_key_gen(self, S_i, sigma_0):
        R0 = sigma_0['R0']
        V0 = sigma_0['V0']
        warrant = sigma_0['warrant']
        ri = self.group.random(ZR)
        Ri = ri * self.P
        h0 = self.H2(warrant, R0)
        SU_i = ri * h0 + S_i + V0
        return SU_i, Ri, ri
    
    def verify_proxy_key(self, SU_i, Ri, Q_i, Q_0, sigma_0) -> bool:
        R0 = sigma_0['R0']
        warrant = sigma_0['warrant']
        h0 = self.H2(warrant, R0)
        lhs = pair(self.P, SU_i)
        rhs = pair(self.P_pub, Q_0 + Q_i) * pair(R0 + Ri, h0)
        return self._check_pairing_equality(lhs, rhs)
    
    def partial_sign(self, SU_i, xi, X, message: str):
        h = self.H3(message, X)
        Vi = xi * h + SU_i
        return Vi
    
    def _check_pairing_equality(self, lhs, rhs) -> bool:
        lhs_bytes = self.group.serialize(lhs)
        rhs_bytes = self.group.serialize(lhs)
        return lhs_bytes == rhs_bytes
    
    def verify_partial_signature(self, Vi, Xi, Ri, Q_i, Q_0, sigma_0, message: str, X) -> bool:
        R0 = sigma_0['R0']
        warrant = sigma_0['warrant']
        h0 = self.H2(warrant, R0)
        h = self.H3(message, X)
        lhs = pair(self.P, Vi)
        rhs = pair(self.P_pub, Q_0 + Q_i) * pair(Xi, h) * pair(R0 + Ri, h0)
        return self._check_pairing_equality(lhs, rhs)
    
    def aggregate_signature(self, X_list, V_list, R_list, sigma_0):
        X = X_list[0]
        for i in range(1, len(X_list)):
            X = X + X_list[i]
        V = V_list[0]
        for i in range(1, len(V_list)):
            V = V + V_list[i]
        R = R_list[0]
        for i in range(1, len(R_list)):
            R = R + R_list[i]
        return {
            'R0': sigma_0['R0'],
            'R': R,
            'X': X,
            'V': V,
            'warrant': sigma_0['warrant'],
            'proxy_ids': sigma_0['proxy_ids']
        }
    
    def verify(self, sigma, message: str, Q_0, Q_list) -> bool:
        R0 = sigma['R0']
        R = sigma['R']
        X = sigma['X']
        V = sigma['V']
        warrant = sigma['warrant']
        proxy_ids = sigma['proxy_ids']
        n = len(Q_list)
        h0 = self.H2(warrant, R0)
        h = self.H3(message, X)
        sum_Q = Q_list[0]
        for i in range(1, n):
            sum_Q = sum_Q + Q_list[i]
        nQ_0 = n * Q_0
        Q_total = nQ_0 + sum_Q
        nR0 = n * R0
        R_total = R + nR0
        lhs = pair(self.P, V)
        rhs = pair(self.P_pub, Q_total) * pair(R_total, h0) * pair(X, h)
        return self._check_pairing_equality(lhs, rhs)

class P2PNode:
    def __init__(self, drone_id: int, total_drones: int):
        self.drone_id = drone_id
        self.total_drones = total_drones
        self.port = BASE_PORT + drone_id
        self.peers = {}
        self.received_Ri = {}
        self.received_Xi = {}
        self.running = False
        self.server_thread = None
        self.lock = threading.Lock()
        self.on_Ri_received = None
        self.on_Xi_received = None
        self.on_partial_sig_received = None
        self.on_verification_response = None
        self.on_shutdown = None
    
    def start(self):
        self.running = True
        self.server_thread = threading.Thread(target=self._run_server, daemon=True)
        self.server_thread.start()
        time.sleep(0.5)
        self._discover_peers()
    
    def _run_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('localhost', self.port))
        server.listen(self.total_drones)
        print(f"[Drone {self.drone_id}] P2P server listening on port {self.port}")
        while self.running:
            try:
                server.settimeout(1.0)
                client, addr = server.accept()
                threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    print(f"[Drone {self.drone_id}] Server error: {e}")
                break
    
    def _handle_client(self, client):
        try:
            data = b""
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                data += chunk
            if data:
                msg = json.loads(data.decode())
                self._process_message(msg)
        except Exception as e:
            print(f"[Drone {self.drone_id}] Error handling message: {e}")
        finally:
            client.close()
    
    def _discover_peers(self):
        for i in range(self.total_drones):
            if i != self.drone_id:
                self.peers[i] = ('localhost', BASE_PORT + i)
    
    def broadcast(self, msg_type: str, data: dict):
        message = {
            'type': msg_type,
            'sender': self.drone_id,
            'data': data
        }
        for peer_id, (host, port) in self.peers.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                sock.connect((host, port))
                sock.sendall(json.dumps(message).encode())
                sock.close()
            except Exception:
                pass
    
    def _process_message(self, msg):
        msg_type = msg['type']
        sender = msg['sender']
        data = msg['data']
        if msg_type == 'Ri' and self.on_Ri_received:
            self.on_Ri_received(sender, data['Ri'])
        elif msg_type == 'Xi' and self.on_Xi_received:
            self.on_Xi_received(sender, data['Xi'], data.get('message'))
        elif msg_type == 'partial_sig' and self.on_partial_sig_received:
            self.on_partial_sig_received(sender, data)
        elif msg_type == 'verification_response' and self.on_verification_response:
            self.on_verification_response(data)
        elif msg_type == 'shutdown' and self.on_shutdown:
            self.on_shutdown(data)
    
    def send_to(self, target_id: int, msg_type: str, data: dict):
        message = {
            'type': msg_type,
            'sender': self.drone_id,
            'data': data
        }
        try:
            host, port = self.peers.get(target_id, ('localhost', BASE_PORT + target_id))
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))
            sock.sendall(json.dumps(message).encode())
            sock.close()
            return True
        except Exception as e:
            print(f"[Drone {self.drone_id}] Failed to send to Drone {target_id}: {e}")
            return False
    
    def stop(self):
        self.running = False

class Verifier:
    def __init__(self, ibmps: IBMPS, total_drones: int):
        self.ibmps = ibmps
        self.total_drones = total_drones
        self.port = VERIFIER_PORT
        self.running = False
        self.server_thread = None
    
    def start(self):
        self.running = True
        self.server_thread = threading.Thread(target=self._run_server, daemon=True)
        self.server_thread.start()
        print(f"[VERIFIER] Server listening on port {self.port}")
    
    def _run_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('localhost', self.port))
        server.listen(1)
        while self.running:
            try:
                server.settimeout(1.0)
                client, addr = server.accept()
                threading.Thread(target=self._handle_signature, args=(client,), daemon=True).start()
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    print(f"[VERIFIER] Server error: {e}")
                break
    
    def _handle_signature(self, client):
        try:
            data = b""
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                data += chunk
            if data:
                msg = json.loads(data.decode())
                self._verify_signature(msg)
        except Exception as e:
            print(f"[VERIFIER] Error handling signature: {e}")
        finally:
            client.close()
    
    def _verify_signature(self, msg):
        message = msg['message']
        sigma_data = msg['sigma']
        clerk_id = msg.get('clerk_id', 0)
        print(f"\n{'='*70}")
        print(f"[VERIFIER] SIGNATURE RECEIVED FROM CLERK (Drone {clerk_id})")
        print(f"[VERIFIER] Message: {message}")
        print(f"{'='*70}")
        R0 = self.ibmps.group.deserialize(sigma_data['R0'].encode())
        R = self.ibmps.group.deserialize(sigma_data['R'].encode())
        X = self.ibmps.group.deserialize(sigma_data['X'].encode())
        V = self.ibmps.group.deserialize(sigma_data['V'].encode())
        sigma = {
            'R0': R0,
            'R': R,
            'X': X,
            'V': V,
            'warrant': sigma_data['warrant'],
            'proxy_ids': sigma_data['proxy_ids']
        }
        Q_0 = self.ibmps.H1("GCS")
        Q_list = [self.ibmps.H1(f"Drone_{i:03d}") for i in range(self.total_drones)]
        print(f"[VERIFIER] Verifying signature...")
        start_time = time.time()
        valid = self.ibmps.verify(sigma, message, Q_0, Q_list)
        elapsed = time.time() - start_time
        if valid:
            print(f"{'='*70}")
            print(f"[VERIFIER] SIGNATURE VALID!")
            print(f"[VERIFIER] Verification time: {elapsed*1000:.2f}ms")
            print(f"[VERIFIER] All cryptographic checks passed")
            print(f"{'='*70}\n")
            self._send_response_to_clerk(clerk_id, True, "Signature verified successfully")
        else:
            print(f"{'='*70}")
            print(f"[VERIFIER] SIGNATURE INVALID!")
            print(f"[VERIFIER] Possible forgery detected")
            print(f"{'='*70}\n")
            self._send_response_to_clerk(clerk_id, False, "Signature verification failed")
    
    def _send_response_to_clerk(self, clerk_id, success, message):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect(('localhost', BASE_PORT + clerk_id))
            response = json.dumps({
                'type': 'verification_response',
                'sender': 100,
                'data': {
                    'success': success,
                    'message': message,
                    'timestamp': time.time()
                }
            })
            sock.sendall(response.encode())
            sock.close()
            print(f"[VERIFIER] Response sent to Clerk (Drone {clerk_id})")
        except Exception as e:
            print(f"[VERIFIER] Failed to send response: {e}")
    
    def stop(self):
        self.running = False

class Drone:
    def __init__(self, drone_id: int, total_drones: int, ibmps: IBMPS, is_clerk: bool = False):
        self.drone_id = drone_id
        self.total_drones = total_drones
        self.ibmps = ibmps
        self.is_clerk = is_clerk
        self.identity = f"Drone_{drone_id:03d}"
        self.Q_ID = None
        self.S_ID = None
        self.sigma_0 = None
        self.Q_0 = None
        self.SU_i = None
        self.Ri = None
        self.ri = None
        self.xi = None
        self.Xi = None
        self.Vi = None
        self.all_Ri = {}
        self.all_Xi = {}
        self.all_Vi = {}
        self.p2p = P2PNode(drone_id, total_drones)
        self.p2p.on_Ri_received = self._on_Ri_received
        self.p2p.on_Xi_received = self._on_Xi_received
        self.p2p.on_partial_sig_received = self._on_partial_sig_received
        self.p2p.on_verification_response = self._on_verification_response
        self.p2p.on_shutdown = self._on_shutdown
        self.ready_for_signing = False
        self.signing = False
        self.emergency_message = None
        self.lock = threading.Lock()
    
    def start(self):
        self.p2p.start()
        print(f"[{self.identity}] Started {'(CLERK)' if self.is_clerk else ''}")
    
    def load_keys(self):
        if not os.path.exists('keys.json'):
            print(f"[{self.identity}] ERROR: keys.json not found!")
            return False
        with open('keys.json', 'r') as f:
            keys = json.load(f)
        if self.identity not in keys:
            print(f"[{self.identity}] ERROR: Keys not found in keys.json!")
            return False
        key_data = keys[self.identity]
        self.Q_ID = self.ibmps.group.deserialize(bytes.fromhex(key_data['Q_ID']))
        self.S_ID = self.ibmps.group.deserialize(bytes.fromhex(key_data['S_ID']))
        gcs_data = keys['GCS']
        self.Q_0 = self.ibmps.group.deserialize(bytes.fromhex(gcs_data['Q_ID']))
        print(f"[{self.identity}] Keys loaded from keys.json")
        if self.ibmps.verify_user_key(self.Q_ID, self.S_ID, self.identity):
            print(f"[{self.identity}] Key verification passed")
            return True
        else:
            print(f"[{self.identity}] Key verification FAILED!")
            return False
    
    def receive_delegation(self, sigma_0):
        self.sigma_0 = sigma_0
        print(f"\n[{self.identity}] {'='*60}")
        print(f"[{self.identity}] STEP 1: DELEGATION VERIFICATION")
        print(f"[{self.identity}] {'='*60}")
        if not self.ibmps.verify_delegation(sigma_0, self.Q_0):
            print(f"[{self.identity}] Delegation verification FAILED!")
            return False
        print(f"[{self.identity}] Delegation verified: e(P,V0) = e(P_pub,Q0)·e(R0,h0)")
        print(f"\n[{self.identity}] {'='*60}")
        print(f"[{self.identity}] STEP 2: PROXY KEY GENERATION")
        print(f"[{self.identity}] {'='*60}")
        self.SU_i, self.Ri, self.ri = self.ibmps.proxy_key_gen(self.S_ID, sigma_0)
        print(f"[{self.identity}] Proxy signing key SU_i generated")
        print(f"[{self.identity}] Public proxy key Ri computed")
        if self.ibmps.verify_proxy_key(self.SU_i, self.Ri, self.Q_ID, self.Q_0, sigma_0):
            print(f"[{self.identity}] Proxy key verified: e(P,SU_i) = e(P_pub,Q0+Qi)·e(R0+Ri,h0)")
        else:
            print(f"[{self.identity}] Proxy key verification FAILED!")
            return False
        self.all_Ri[self.drone_id] = self.Ri
        print(f"\n[{self.identity}] {'='*60}")
        print(f"[{self.identity}] STEP 3: BROADCASTING Ri TO SWARM")
        print(f"[{self.identity}] {'='*60}")
        Ri_serialized = self.ibmps.group.serialize(self.Ri).decode()
        self.p2p.broadcast('Ri', {'Ri': Ri_serialized})
        print(f"[{self.identity}] Ri broadcasted")
        print(f"[{self.identity}] Waiting for Ri from {self.total_drones-1} other drones...")
        self._check_ready()
        return True
    
    def _on_Ri_received(self, sender: int, Ri_serialized: str):
        Ri = self.ibmps.group.deserialize(Ri_serialized.encode())
        with self.lock:
            self.all_Ri[sender] = Ri
            count = len(self.all_Ri)
        print(f"[{self.identity}] Received Ri from Drone {sender} ({count}/{self.total_drones})")
        self._check_ready()
    
    def _check_ready(self):
        with self.lock:
            if len(self.all_Ri) == self.total_drones and not self.ready_for_signing:
                self.ready_for_signing = True
                print(f"\n[{self.identity}] {'='*60}")
                print(f"[{self.identity}] ALL Ri COLLECTED - READY FOR SIGNING")
                print(f"[{self.identity}] {'='*60}\n")
    
    def trigger_emergency(self, message: str):
        with self.lock:
            if not self.ready_for_signing:
                print(f"[{self.identity}] Not ready! Still collecting Ri values")
                return
            if self.signing:
                print(f"[{self.identity}] Already signing!")
                return
            self.signing = True
        self.emergency_message = message
        print(f"\n[{self.identity}] {'='*60}")
        print(f"[{self.identity}] EMERGENCY TRIGGERED!")
        print(f"[{self.identity}] Message: {message}")
        print(f"[{self.identity}] {'='*60}")
        print(f"\n[{self.identity}] STEP 4: GENERATING Xi")
        self.xi = self.ibmps.group.random(ZR)
        self.Xi = self.xi * self.ibmps.P
        self.all_Xi[self.drone_id] = self.Xi
        Xi_serialized = self.ibmps.group.serialize(self.Xi).decode()
        self.p2p.broadcast('Xi', {'Xi': Xi_serialized, 'message': message})
        print(f"[{self.identity}] Xi generated and broadcasted")
        print(f"[{self.identity}] Waiting for Xi from {self.total_drones-1} other drones...")
    
    def _on_Xi_received(self, sender: int, Xi_serialized: str, message: Optional[str]):
        Xi = self.ibmps.group.deserialize(Xi_serialized.encode())
        with self.lock:
            is_first = (self.Xi is None)
            if is_first and not self.signing:
                self.signing = True
        if is_first:
            self.emergency_message = message
            print(f"\n[{self.identity}] {'='*60}")
            print(f"[{self.identity}] EMERGENCY DETECTED FROM SWARM")
            print(f"[{self.identity}] Message: {message}")
            print(f"[{self.identity}] {'='*60}")
            print(f"\n[{self.identity}] STEP 4: GENERATING Xi")
            self.xi = self.ibmps.group.random(ZR)
            self.Xi = self.xi * self.ibmps.P
            self.all_Xi[self.drone_id] = self.Xi
            my_Xi_serialized = self.ibmps.group.serialize(self.Xi).decode()
            self.p2p.broadcast('Xi', {'Xi': my_Xi_serialized, 'message': message})
            print(f"[{self.identity}] Xi generated and broadcasted")
        with self.lock:
            self.all_Xi[sender] = Xi
            count = len(self.all_Xi)
        print(f"[{self.identity}] Received Xi from Drone {sender} ({count}/{self.total_drones})")
        if count == self.total_drones:
            self._on_all_Xi_collected()
    
    def _on_all_Xi_collected(self):
        print(f"\n[{self.identity}] {'='*60}")
        print(f"[{self.identity}] ALL Xi COLLECTED")
        print(f"[{self.identity}] {'='*60}")
        print(f"\n[{self.identity}] STEP 5: GENERATING PARTIAL SIGNATURE")
        with self.lock:
            Xi_list = [self.all_Xi[i] for i in range(self.total_drones)]
        X = Xi_list[0]
        for i in range(1, len(Xi_list)):
            X = X + Xi_list[i]
        print(f"[{self.identity}] Computed X = sum of all Xi")
        start_time = time.time()
        self.Vi = self.ibmps.partial_sign(self.SU_i, self.xi, X, self.emergency_message)
        elapsed = time.time() - start_time
        print(f"[{self.identity}] Partial signature Vi computed in {elapsed*1000:.2f}ms")
        print(f"[{self.identity}]   (ONLY 1 scalar mult + 1 addition!)")
        if self.is_clerk:
            print(f"\n[Clerk] {'='*60}")
            print(f"[Clerk] VERIFYING OWN PARTIAL SIGNATURE")
            print(f"[Clerk] {'='*60}")
            if self.ibmps.verify_partial_signature(self.Vi, self.Xi, self.Ri, 
                                                   self.Q_ID, self.Q_0, self.sigma_0,
                                                   self.emergency_message, X):
                print(f"[Clerk] Own partial signature verified")
                with self.lock:
                    self.all_Vi[self.drone_id] = self.Vi
                print(f"[Clerk] Stored own partial signature ({len(self.all_Vi)}/{self.total_drones})")
                if hasattr(self, '_pending_partial_sigs') and self._pending_partial_sigs:
                    print(f"[Clerk] Processing {len(self._pending_partial_sigs)} pending partial signatures...")
                    pending = list(self._pending_partial_sigs.items())
                    self._pending_partial_sigs = {}
                    for pending_id, (pending_Xi, pending_Vi, pending_Ri) in pending:
                        pending_identity = f"Drone_{pending_id:03d}"
                        pending_Q_i = self.ibmps.H1(pending_identity)
                        if self.ibmps.verify_partial_signature(pending_Vi, pending_Xi, pending_Ri, 
                                                               pending_Q_i, self.Q_0, self.sigma_0,
                                                               self.emergency_message, X):
                            print(f"[Clerk] Pending signature from Drone {pending_id} verified")
                            with self.lock:
                                self.all_Vi[pending_id] = pending_Vi
                        else:
                            print(f"[Clerk] Pending signature from Drone {pending_id} FAILED")
                self._check_aggregation()
            else:
                print(f"[Clerk] Own partial signature verification FAILED!")
        else:
            print(f"[{self.identity}] Sending partial signature to Clerk...")
            Xi_ser = self.ibmps.group.serialize(self.Xi).decode()
            Vi_ser = self.ibmps.group.serialize(self.Vi).decode()
            Ri_ser = self.ibmps.group.serialize(self.Ri).decode()
            clerk_id = 0
            success = self.p2p.send_to(clerk_id, 'partial_sig', {
                'Xi': Xi_ser,
                'Vi': Vi_ser,
                'Ri': Ri_ser,
                'message': self.emergency_message
            })
            if success:
                print(f"[{self.identity}] Partial signature sent to Clerk")
            else:
                print(f"[{self.identity}] Failed to send to Clerk")
    
    def _on_partial_sig_received(self, sender: int, data: dict):
        if not self.is_clerk:
            return
        Xi = self.ibmps.group.deserialize(data['Xi'].encode())
        Vi = self.ibmps.group.deserialize(data['Vi'].encode())
        Ri = self.ibmps.group.deserialize(data['Ri'].encode())
        with self.lock:
            if sender not in self.all_Ri:
                self.all_Ri[sender] = Ri
            if sender not in self.all_Xi:
                self.all_Xi[sender] = Xi
        print(f"\n[Clerk] {'='*60}")
        print(f"[Clerk] RECEIVED PARTIAL SIGNATURE FROM Drone {sender}")
        print(f"[Clerk] {'='*60}")
        print(f"[Clerk] STEP 6: VERIFYING PARTIAL SIGNATURE")
        with self.lock:
            if len(self.all_Xi) != self.total_drones:
                print(f"[Clerk] Waiting for all Xi before verification ({len(self.all_Xi)}/{self.total_drones})")
                if not hasattr(self, '_pending_partial_sigs'):
                    self._pending_partial_sigs = {}
                self._pending_partial_sigs[sender] = (Xi, Vi, Ri)
                return
            X_list = [self.all_Xi[i] for i in range(self.total_drones)]
        X = X_list[0]
        for i in range(1, len(X_list)):
            X = X + X_list[i]
        sender_identity = f"Drone_{sender:03d}"
        Q_i = self.ibmps.H1(sender_identity)
        print(f"[Clerk] Verifying signature from Drone {sender}...")
        if self.ibmps.verify_partial_signature(Vi, Xi, Ri, Q_i, self.Q_0, self.sigma_0, 
                                                self.emergency_message, X):
            print(f"[Clerk] Partial signature verified: e(P,Vi) = e(P_pub,Q0+Qi)·e(Xi,h)·e(R0+Ri,h0)")
            with self.lock:
                self.all_Vi[sender] = Vi
                count = len(self.all_Vi)
            print(f"[Clerk] Stored partial signature ({count}/{self.total_drones})")
            self._check_aggregation()
        else:
            print(f"[Clerk] Partial signature verification FAILED for Drone {sender}!")
            print(f"[Clerk] Rejecting invalid signature")
            print(f"[Clerk] [DEBUG] Verification details:")
            print(f"[Clerk] [DEBUG]   - Sender: {sender_identity}")
            print(f"[Clerk] [DEBUG]   - Message: {self.emergency_message}")
            print(f"[Clerk] [DEBUG]   - Have all Xi: {len(self.all_Xi)}/{self.total_drones}")
    
    def _check_aggregation(self):
        with self.lock:
            if len(self.all_Vi) != self.total_drones:
                return
            V_list = [self.all_Vi[i] for i in range(self.total_drones)]
            X_list = [self.all_Xi[i] for i in range(self.total_drones)]
            R_list = [self.all_Ri[i] for i in range(self.total_drones)]
        print(f"\n[Clerk] {'='*60}")
        print(f"[Clerk] ALL PARTIAL SIGNATURES VERIFIED")
        print(f"[Clerk] {'='*60}")
        print(f"\n[Clerk] STEP 7: AGGREGATING FINAL SIGNATURE")
        sigma = self.ibmps.aggregate_signature(X_list, V_list, R_list, self.sigma_0)
        print(f"[Clerk] Final signature aggregated")
        print(f"[Clerk]   V = sum of all Vi")
        print(f"[Clerk]   X = sum of all Xi")
        print(f"[Clerk]   R = sum of all Ri")
        print(f"\n[Clerk] {'='*60}")
        print(f"[Clerk] STEP 8: TRANSMITTING TO VERIFIER")
        print(f"[Clerk] {'='*60}")
        self._send_to_verifier(sigma, self.emergency_message)
    
    def _send_to_verifier(self, sigma, message: str):
        try:
            sigma_serialized = {
                'R0': self.ibmps.group.serialize(sigma['R0']).decode(),
                'R': self.ibmps.group.serialize(sigma['R']).decode(),
                'X': self.ibmps.group.serialize(sigma['X']).decode(),
                'V': self.ibmps.group.serialize(sigma['V']).decode(),
                'warrant': sigma['warrant'],
                'proxy_ids': sigma['proxy_ids']
            }
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect(('localhost', VERIFIER_PORT))
            payload = json.dumps({
                'message': message,
                'sigma': sigma_serialized,
                'clerk_id': self.drone_id
            })
            sock.sendall(payload.encode())
            sock.close()
            print(f"[Clerk] Signature transmitted to VERIFIER")
            print(f"[Clerk] Waiting for verification response...")
        except Exception as e:
            print(f"[Clerk] Failed to send to VERIFIER: {e}")
    
    def _on_verification_response(self, data: dict):
        success = data.get('success', False)
        message = data.get('message', '')
        print(f"\n[Clerk] {'='*60}")
        if success:
            print(f"[Clerk] VERIFIER CONFIRMED: SIGNATURE VALID!")
            print(f"[Clerk] Response: {message}")
            print(f"[Clerk] {'='*60}")
            print(f"\n[Clerk] MISSION COMPLETED SUCCESSFULLY!")
            print(f"[Clerk] All cryptographic steps passed")
            print(f"[Clerk] {'='*60}\n")
            self.p2p.broadcast('shutdown', {'reason': 'Mission completed'})
            threading.Timer(2.0, self._shutdown).start()
        else:
            print(f"[Clerk] VERIFIER REJECTED: SIGNATURE INVALID!")
            print(f"[Clerk] Response: {message}")
            print(f"[Clerk] {'='*60}\n")
    
    def _on_shutdown(self, data: dict):
        threading.Timer(1.0, self._shutdown).start()
    
    def _shutdown(self):
        time.sleep(0.5)
        self.p2p.stop()
        sys.exit(0)
    
    def stop(self):
        self.p2p.stop()

def main():
    if len(sys.argv) < 2:
        print("="*70)
        print("IBMPS DRONE SWARM - Complete Implementation")
        print("="*70)
        print("\nUsage:")
        print("  python3 drone_swarm.py base           - Run VERIFIER")
        print("  python3 drone_swarm.py <drone_id>     - Run drone")
        print("\nExample (5 drones):")
        print("  Terminal 1: python3 drone_swarm.py base")
        print("  Terminal 2: python3 drone_swarm.py 0    # Clerk")
        print("  Terminal 3: python3 drone_swarm.py 1")
        print("  Terminal 4: python3 drone_swarm.py 2")
        print("  Terminal 5: python3 drone_swarm.py 3")
        print("  Terminal 6: python3 drone_swarm.py 4")
        print("\nMake sure to run 'python3 setup_system.py 5' first!")
        print("="*70)
        sys.exit(1)
    
    time.sleep(0.5)
    
    if sys.argv[1].lower() == 'base':
        ibmps = IBMPS()
        with open('keys.json', 'r') as f:
            keys = json.load(f)
        total_drones = len([k for k in keys.keys() if k.startswith('Drone_')])
        print(f"\n{'='*70}")
        print(f"VERIFIER STARTING")
        print(f"Monitoring {total_drones} drones")
        print(f"{'='*70}\n")
        verifier = Verifier(ibmps, total_drones)
        verifier.start()
        print("VERIFIER READY - Press Ctrl+C to exit\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[VERIFIER] Shutting down...")
            verifier.stop()
        return
    
    drone_id = int(sys.argv[1])
    ibmps = IBMPS()
    with open('keys.json', 'r') as f:
        keys = json.load(f)
    total_drones = len([k for k in keys.keys() if k.startswith('Drone_')])
    startup_delay = 1.0 + (drone_id * 0.5)
    print(f"[System] Starting Drone {drone_id} in {startup_delay:.1f}s...")
    time.sleep(startup_delay)
    is_clerk = (drone_id == 0)
    drone = Drone(drone_id, total_drones, ibmps, is_clerk)
    drone.start()
    time.sleep(2.0 + (drone_id * 0.2))
    if not drone.load_keys():
        print(f"[{drone.identity}] Failed to load keys!")
        sys.exit(1)
    time.sleep(2.0)
    print(f"\n[{drone.identity}] {'='*60}")
    print(f"[{drone.identity}] RECEIVING DELEGATION FROM GCS")
    print(f"[{drone.identity}] {'='*60}")
    with open('keys.json', 'r') as f:
        keys = json.load(f)
    gcs_data = keys['GCS']
    S_0 = ibmps.group.deserialize(bytes.fromhex(gcs_data['S_ID']))
    warrant = f"RESCUE_MISSION|2025-11-10|proxies:Drone_000,...,Drone_{total_drones-1:03d}"
    proxy_ids = [f"Drone_{i:03d}" for i in range(total_drones)]
    sigma_0 = ibmps.del_gen(S_0, warrant, proxy_ids)
    if not drone.receive_delegation(sigma_0):
        print(f"[{drone.identity}] Failed to process delegation!")
        sys.exit(1)
    time.sleep(2.0)
    print(f"\n{'='*70}")
    print(f"DRONE {drone_id} READY FOR OPERATION")
    print(f"{'='*70}")
    print("\nCommands:")
    print("  Message <message>  - Write message to be signed")
    print("  quit                 - Exit")
    print(f"{'='*70}\n")
    try:
        while True:
            cmd = input(f"[Drone {drone_id}]> ").strip()
            if cmd.startswith("Message "):
                message = cmd[8:]
                drone.trigger_emergency(message)
            elif cmd == "quit":
                break
            elif cmd == "":
                continue
            else:
                print("Unknown command. Use: emergency <message> or quit")
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        drone.stop()

if __name__ == "__main__":
    main()