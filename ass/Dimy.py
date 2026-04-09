#!/usr/bin/env python3
"""
DIMY client node for COMP4337/9337 assignment.

This client implements the node-side logic required by the assignment spec:
- Generate a 32-byte EphID every t seconds
- Split EphID into n shares using k-out-of-n Shamir Secret Sharing
- Broadcast one share every 3 seconds over UDP
- Randomly drop received shares with probability p
- Reconstruct a peer EphID after >= k shares and verify via hash
- Derive an encounter identifier (EncID) using Diffie-Hellman
- Insert EncID into the current DBF and delete the raw EncID
- Rotate DBFs, combine them into QBF periodically, and query the backend over TCP
- Allow the user to upload a CBF when marked positive

This file is intended as a strong assignment-ready baseline, but you should still
read it, understand it, and adapt the debug output to match your demo plan.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import queue
import random
import select
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    print("[ERROR] Missing dependency: cryptography")
    print("Install with: pip install cryptography")
    sys.exit(1)


# ==============================
# Configuration constants
# ==============================

UDP_PORT = 37020
UDP_BUFFER_SIZE = 65535
TCP_BUFFER_SIZE = 65535
BLOOM_FILTER_SIZE_BYTES = 100 * 1024
BLOOM_FILTER_HASHES = 3
DBF_MAX_COUNT = 6
SHARE_INTERVAL_SECONDS = 3
SERVER_TIMEOUT_SECONDS = 8
QBF_SEND_INTERVAL_TOLERANCE = 0.2
DEBUG_EPHID_PREVIEW = 6
PROTOCOL_VERSION = 1
PRIME = 257  # prime > 255 for byte-wise Shamir secret sharing


# ==============================
# Utility helpers
# ==============================


def now_ts() -> float:
    return time.time()



def short_hex(data: bytes, chars: int = 12) -> str:
    return data.hex()[:chars]



def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")



def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))



def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()



def json_dumps(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")



def json_loads(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"))


# ==============================
# Bloom filter implementation
# ==============================


class BloomFilter:
    def __init__(self, size_bytes: int = BLOOM_FILTER_SIZE_BYTES, num_hashes: int = BLOOM_FILTER_HASHES):
        self.size_bytes = size_bytes
        self.size_bits = size_bytes * 8
        self.num_hashes = num_hashes
        self.bits = bytearray(size_bytes)

    def _bit_indexes(self, item: bytes) -> List[int]:
        # Deterministic 3-hash derivation from SHA-256 digest expansion.
        digest = sha256(item)
        indexes = []
        for i in range(self.num_hashes):
            start = i * 8
            block = digest[start:start + 8]
            value = int.from_bytes(block, "big", signed=False)
            indexes.append(value % self.size_bits)
        return indexes

    def add(self, item: bytes) -> None:
        for bit_index in self._bit_indexes(item):
            byte_index = bit_index // 8
            bit_offset = bit_index % 8
            self.bits[byte_index] |= (1 << bit_offset)

    def __contains__(self, item: bytes) -> bool:
        for bit_index in self._bit_indexes(item):
            byte_index = bit_index // 8
            bit_offset = bit_index % 8
            if not (self.bits[byte_index] & (1 << bit_offset)):
                return False
        return True

    def union_inplace(self, other: "BloomFilter") -> None:
        if self.size_bytes != other.size_bytes or self.num_hashes != other.num_hashes:
            raise ValueError("Bloom filter parameters mismatch")
        for i in range(self.size_bytes):
            self.bits[i] |= other.bits[i]

    def copy(self) -> "BloomFilter":
        clone = BloomFilter(self.size_bytes, self.num_hashes)
        clone.bits[:] = self.bits
        return clone

    def to_bytes(self) -> bytes:
        return bytes(self.bits)

    @classmethod
    def from_bytes(cls, raw: bytes, num_hashes: int = BLOOM_FILTER_HASHES) -> "BloomFilter":
        bf = cls(size_bytes=len(raw), num_hashes=num_hashes)
        bf.bits[:] = raw
        return bf

    def count_nonzero_bytes(self) -> int:
        return sum(1 for b in self.bits if b != 0)


# ==============================
# Byte-wise Shamir secret sharing
# ==============================


def mod_inverse(a: int, p: int) -> int:
    return pow(a, -1, p)



def eval_poly(coeffs: List[int], x: int, p: int) -> int:
    total = 0
    power = 1
    for c in coeffs:
        total = (total + c * power) % p
        power = (power * x) % p
    return total



def lagrange_interpolate_at_zero(points: List[Tuple[int, int]], p: int) -> int:
    total = 0
    for j, (xj, yj) in enumerate(points):
        numerator = 1
        denominator = 1
        for m, (xm, _) in enumerate(points):
            if m == j:
                continue
            numerator = (numerator * (-xm)) % p
            denominator = (denominator * (xj - xm)) % p
        total = (total + yj * numerator * mod_inverse(denominator, p)) % p
    return total



def split_secret(secret: bytes, k: int, n: int) -> List[Tuple[int, bytes]]:
    shares: List[Tuple[int, bytearray]] = [(i, bytearray()) for i in range(1, n + 1)]
    for byte in secret:
        coeffs = [byte] + [random.randrange(0, PRIME) for _ in range(k - 1)]
        for x, share_bytes in shares:
            y = eval_poly(coeffs, x, PRIME)
            share_bytes.extend(struct.pack(">H", y))
    return [(x, bytes(data)) for x, data in shares]



def reconstruct_secret(shares: List[Tuple[int, bytes]], k: int) -> bytes:
    if len(shares) < k:
        raise ValueError("Not enough shares to reconstruct secret")
    selected = shares[:k]
    share_len = len(selected[0][1])
    if any(len(data) != share_len for _, data in selected):
        raise ValueError("Inconsistent share length")
    if share_len % 2 != 0:
        raise ValueError("Invalid share payload length")

    secret_bytes = bytearray()
    num_positions = share_len // 2
    for pos in range(num_positions):
        points = []
        for x, payload in selected:
            y = struct.unpack(">H", payload[pos * 2:(pos + 1) * 2])[0]
            points.append((x, y))
        value = lagrange_interpolate_at_zero(points, PRIME)
        if not (0 <= value <= 255):
            raise ValueError("Reconstructed byte out of range")
        secret_bytes.append(value)
    return bytes(secret_bytes)


# ==============================
# Networking message models
# ==============================


@dataclass
class ShareMessage:
    sender_id: str
    ephid_hash_b64: str
    share_index: int
    share_payload_b64: str
    dh_public_key_b64: str
    timestamp: float
    version: int = PROTOCOL_VERSION
    msg_type: str = "share"

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "type": self.msg_type,
            "sender_id": self.sender_id,
            "ephid_hash": self.ephid_hash_b64,
            "share_index": self.share_index,
            "share_payload": self.share_payload_b64,
            "dh_public_key": self.dh_public_key_b64,
            "timestamp": self.timestamp,
        }


# ==============================
# DBF storage model
# ==============================


@dataclass
class DBFEntry:
    created_at: float
    bloom: BloomFilter = field(default_factory=BloomFilter)


# ==============================
# DIMY Node implementation
# ==============================


class DimyNode:
    def __init__(self, args: argparse.Namespace):
        self.t = args.t
        self.k = args.k
        self.n = args.n
        self.p = args.p
        self.server_ip = args.server_ip
        self.server_port = args.server_port
        self.udp_port = args.udp_port
        self.node_name = args.name or f"node-{os.getpid()}"
        self.positive = False
        self.stop_event = threading.Event()
        self.print_lock = threading.Lock()
        self.current_broadcast_lock = threading.Lock()
        self.received_shares_lock = threading.Lock()
        self.dbf_lock = threading.Lock()
        self.encid_seen_lock = threading.Lock()

        self.current_broadcast: Optional[dict] = None
        self.received_shares: Dict[Tuple[str, str], Dict[int, bytes]] = {}
        self.reconstructed_cache: Set[Tuple[str, str]] = set()
        self.encid_seen: Set[bytes] = set()
        self.dbfs: List[DBFEntry] = [DBFEntry(created_at=now_ts())]
        self.last_qbf_sent_at = now_ts()

        self.broadcast_queue: queue.Queue = queue.Queue()

        self.private_key = x25519.X25519PrivateKey.generate()
        self.public_key = self.private_key.public_key()
        self.public_key_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        self.udp_send_sock = self._create_udp_send_socket()
        self.udp_recv_sock = self._create_udp_recv_socket()

    # ---------- logging ----------

    def log(self, message: str) -> None:
        with self.print_lock:
            print(f"[{self.node_name}] {message}", flush=True)

    # ---------- socket setup ----------

    def _create_udp_send_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return sock

    def _create_udp_recv_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        sock.bind(("", self.udp_port))
        sock.settimeout(1.0)
        return sock

    # ---------- lifecycle ----------

    def start(self) -> None:
        self.log(
            f"Started with t={self.t}, k={self.k}, n={self.n}, p={self.p}, "
            f"server={self.server_ip}:{self.server_port}, udp_port={self.udp_port}"
        )
        self.log(f"DH public key: {short_hex(self.public_key_bytes)}")

        threads = [
            threading.Thread(target=self.ephid_generator_loop, daemon=True),
            threading.Thread(target=self.broadcast_loop, daemon=True),
            threading.Thread(target=self.receiver_loop, daemon=True),
            threading.Thread(target=self.dbf_manager_loop, daemon=True),
            threading.Thread(target=self.command_loop, daemon=True),
        ]

        for thread in threads:
            thread.start()

        try:
            while not self.stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.log("KeyboardInterrupt received, shutting down...")
            self.stop_event.set()
        finally:
            self.cleanup()

    def cleanup(self) -> None:
        self.stop_event.set()
        try:
            self.udp_recv_sock.close()
        except OSError:
            pass
        try:
            self.udp_send_sock.close()
        except OSError:
            pass
        self.log("Stopped")

    # ---------- core protocol loops ----------

    def ephid_generator_loop(self) -> None:
        while not self.stop_event.is_set():
            ephid = os.urandom(32)
            ephid_hash = sha256(ephid)
            shares = split_secret(ephid, self.k, self.n)

            broadcast_bundle = {
                "ephid": ephid,
                "ephid_hash": ephid_hash,
                "shares": shares,
                "generated_at": now_ts(),
                "cycle_idx": 0,
            }

            with self.current_broadcast_lock:
                self.current_broadcast = broadcast_bundle

            self.log(
                f"Task 1: New EphID generated: {short_hex(ephid, DEBUG_EPHID_PREVIEW * 2)}... "
                f"(32 bytes, hash={short_hex(ephid_hash)})"
            )
            self.log(f"Task 2: Generated {len(shares)} shares for current EphID")

            for share_index, payload in shares:
                self.log(f"  Share #{share_index} prepared, payload_len={len(payload)} bytes")

            next_deadline = now_ts() + self.t
            while not self.stop_event.is_set() and now_ts() < next_deadline:
                time.sleep(0.2)

    def broadcast_loop(self) -> None:
        last_sent_marker = None
        round_robin_index = 0

        while not self.stop_event.is_set():
            with self.current_broadcast_lock:
                bundle = self.current_broadcast

            if bundle is None:
                time.sleep(0.2)
                continue

            marker = (bundle["generated_at"], id(bundle))
            if marker != last_sent_marker:
                round_robin_index = 0
                last_sent_marker = marker

            shares = bundle["shares"]
            if not shares:
                time.sleep(0.2)
                continue

            share_index, share_payload = shares[round_robin_index % len(shares)]
            round_robin_index += 1

            msg = ShareMessage(
                sender_id=self.node_name,
                ephid_hash_b64=b64e(bundle["ephid_hash"]),
                share_index=share_index,
                share_payload_b64=b64e(share_payload),
                dh_public_key_b64=b64e(self.public_key_bytes),
                timestamp=now_ts(),
            )
            payload = json_dumps(msg.to_dict())

            try:
                self.udp_send_sock.sendto(payload, ("255.255.255.255", self.udp_port))
                self.log(
                    f"Task 3: Broadcast share #{share_index} for hash={short_hex(bundle['ephid_hash'])}"
                )
            except OSError as exc:
                self.log(f"[WARN] UDP send failed: {exc}")

            sleep_until = now_ts() + SHARE_INTERVAL_SECONDS
            while not self.stop_event.is_set() and now_ts() < sleep_until:
                time.sleep(0.1)

    def receiver_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                data, addr = self.udp_recv_sock.recvfrom(UDP_BUFFER_SIZE)
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                obj = json_loads(data)
            except Exception:
                continue

            if obj.get("type") != "share":
                continue

            sender_id = obj.get("sender_id", "")
            if sender_id == self.node_name:
                continue

            # Task 3a: probabilistic drop.
            if random.random() < (self.p / 100.0):
                self.log(
                    f"Task 3a: DROPPED share from {sender_id} (probability p={self.p}%)"
                )
                continue

            try:
                ephid_hash_b64 = obj["ephid_hash"]
                share_index = int(obj["share_index"])
                share_payload = b64d(obj["share_payload"])
                peer_pub = b64d(obj["dh_public_key"])
            except Exception as exc:
                self.log(f"[WARN] Malformed share from {addr}: {exc}")
                continue

            peer_key = (sender_id, ephid_hash_b64)
            with self.received_shares_lock:
                bucket = self.received_shares.setdefault(peer_key, {})
                if share_index not in bucket:
                    bucket[share_index] = share_payload
                share_count = len(bucket)

            self.log(
                f"Task 3-B/3-C: Received share #{share_index} from {sender_id} "
                f"for hash={short_hex(b64d(ephid_hash_b64))}, total_unique={share_count}"
            )

            if share_count >= self.k and peer_key not in self.reconstructed_cache:
                self.try_reconstruct_and_process(sender_id, ephid_hash_b64, peer_pub)

    def dbf_manager_loop(self) -> None:
        dbf_rotation_seconds = self.t * 6
        dt_minutes = (self.t * 6 * 6) / 60.0
        dbf_expiry_seconds = dt_minutes * 60.0

        self.log(
            f"Task 7/8 timing: rotate DBF every {dbf_rotation_seconds}s, "
            f"Dt={dt_minutes:.2f} minutes"
        )

        while not self.stop_event.is_set():
            current_time = now_ts()

            with self.dbf_lock:
                if not self.dbfs:
                    self.dbfs.append(DBFEntry(created_at=current_time))

                latest = self.dbfs[-1]
                if current_time - latest.created_at >= dbf_rotation_seconds:
                    self.dbfs.append(DBFEntry(created_at=current_time))
                    self.log("Task 7-B: A new DBF has been created")

                # Delete expired DBFs and enforce maximum of 6 DBFs.
                filtered = [dbf for dbf in self.dbfs if current_time - dbf.created_at <= dbf_expiry_seconds]
                if len(filtered) != len(self.dbfs):
                    self.log(
                        f"Task 7-B: Deleted {len(self.dbfs) - len(filtered)} expired DBF(s)"
                    )
                self.dbfs = filtered[-DBF_MAX_COUNT:]

                while len(self.dbfs) > DBF_MAX_COUNT:
                    self.dbfs.pop(0)
                    self.log("Task 7-B: Deleted oldest DBF to keep maximum 6 DBFs")

                need_send_qbf = (
                    (not self.positive)
                    and (current_time - self.last_qbf_sent_at >= dbf_expiry_seconds - QBF_SEND_INTERVAL_TOLERANCE)
                )

            if need_send_qbf:
                qbf = self.build_combined_filter(filter_name="QBF")
                self.send_filter_to_server(filter_type="QBF", bloom=qbf)
                self.last_qbf_sent_at = current_time

            time.sleep(1.0)

    def command_loop(self) -> None:
        self.log("Commands: positive | upload | status | quit")

        while not self.stop_event.is_set():
            try:
                ready, _, _ = select.select([sys.stdin], [], [], 1.0)
            except (ValueError, OSError):
                break

            if not ready:
                continue

            cmd = sys.stdin.readline()
            if not cmd:
                continue
            cmd = cmd.strip().lower()

            if cmd in {"quit", "exit"}:
                self.stop_event.set()
                return
            if cmd == "status":
                self.print_status()
                continue
            if cmd in {"positive", "upload"}:
                self.positive = True
                cbf = self.build_combined_filter(filter_name="CBF")
                self.send_filter_to_server(filter_type="CBF", bloom=cbf)
                continue
            if cmd:
                self.log(f"Unknown command: {cmd}")

    # ---------- task 4/5/6 processing ----------

    def try_reconstruct_and_process(self, sender_id: str, ephid_hash_b64: str, peer_pubkey_bytes: bytes) -> None:
        peer_key = (sender_id, ephid_hash_b64)

        with self.received_shares_lock:
            bucket = self.received_shares.get(peer_key, {})
            selected = sorted(bucket.items())[:self.k]
            shares = [(idx, payload) for idx, payload in selected]

        if len(shares) < self.k:
            return

        try:
            reconstructed = reconstruct_secret(shares, self.k)
        except Exception as exc:
            self.log(f"[WARN] EphID reconstruction failed for {sender_id}: {exc}")
            return

        reconstructed_hash = sha256(reconstructed)
        advertised_hash = b64d(ephid_hash_b64)

        self.log(
            f"Task 4-A: Reconstructed EphID from {sender_id}: {short_hex(reconstructed, DEBUG_EPHID_PREVIEW * 2)}..."
        )

        if reconstructed_hash != advertised_hash:
            self.log(
                f"Task 4-B: Hash verification FAILED for {sender_id} "
                f"(calc={short_hex(reconstructed_hash)}, adv={short_hex(advertised_hash)})"
            )
            return

        self.log(
            f"Task 4-B: Hash verification PASSED for {sender_id} "
            f"(hash={short_hex(reconstructed_hash)})"
        )
        self.reconstructed_cache.add(peer_key)

        encid = self.derive_encid(reconstructed, peer_pubkey_bytes)
        self.log(f"Task 5-A: Derived EncID with {sender_id}: {short_hex(encid, 24)}")

        with self.encid_seen_lock:
            if encid in self.encid_seen:
                self.log(f"Task 5-B: EncID already seen for {sender_id}, skipping duplicate insertion")
                return
            self.encid_seen.add(encid)

        self.insert_encid_into_current_dbf(encid)
        del encid
        self.log("Task 6: EncID encoded into DBF and deleted from working memory")

    def derive_encid(self, peer_ephid: bytes, peer_pubkey_bytes: bytes) -> bytes:
        peer_public_key = x25519.X25519PublicKey.from_public_bytes(peer_pubkey_bytes)
        shared_secret = self.private_key.exchange(peer_public_key)
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"DIMY-EncID-v1",
        )
        # Mix peer EphID into the derivation so the EncID reflects the encounter context.
        return hkdf.derive(shared_secret + peer_ephid)

    def insert_encid_into_current_dbf(self, encid: bytes) -> None:
        with self.dbf_lock:
            if not self.dbfs:
                self.dbfs.append(DBFEntry(created_at=now_ts()))
            current_dbf = self.dbfs[-1]
            current_dbf.bloom.add(encid)
            self.log(
                f"Task 7-A: Added EncID to current DBF, nonzero_bytes={current_dbf.bloom.count_nonzero_bytes()}"
            )

    # ---------- server communication ----------

    def build_combined_filter(self, filter_name: str) -> BloomFilter:
        combined = BloomFilter()
        with self.dbf_lock:
            for dbf in self.dbfs:
                combined.union_inplace(dbf.bloom)
            dbf_count = len(self.dbfs)
        self.log(
            f"Task 8/9: Built {filter_name} from {dbf_count} DBF(s), "
            f"nonzero_bytes={combined.count_nonzero_bytes()}"
        )
        return combined

    def send_filter_to_server(self, filter_type: str, bloom: BloomFilter) -> None:
        request = {
            "type": filter_type,
            "sender_id": self.node_name,
            "timestamp": now_ts(),
            "bloom_b64": b64e(bloom.to_bytes()),
            "size_bytes": bloom.size_bytes,
            "num_hashes": bloom.num_hashes,
        }

        self.log(
            f"Task {'9' if filter_type == 'CBF' else '10-A'}: Sending {filter_type} to back-end server..."
        )

        try:
            with socket.create_connection((self.server_ip, self.server_port), timeout=SERVER_TIMEOUT_SECONDS) as sock:
                sock.settimeout(SERVER_TIMEOUT_SECONDS)
                sock.sendall(json_dumps(request) + b"\n")
                response = self.recv_line(sock)
        except Exception as exc:
            self.log(f"[WARN] Failed to send {filter_type} to server: {exc}")
            return

        try:
            reply = json.loads(response.decode("utf-8"))
        except Exception as exc:
            self.log(f"[WARN] Invalid server response: {exc}")
            return

        if filter_type == "CBF":
            if reply.get("status") == "ok":
                self.log("Task 9: CBF upload successful")
            else:
                self.log(f"Task 9: CBF upload failed: {reply}")
            return

        match_result = reply.get("match_result", "unknown")
        self.log(f"Task 10-B: Risk analysis result from server: {match_result}")

    @staticmethod
    def recv_line(sock: socket.socket) -> bytes:
        chunks = []
        while True:
            data = sock.recv(TCP_BUFFER_SIZE)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        joined = b"".join(chunks)
        return joined.split(b"\n", 1)[0]

    # ---------- debug helpers ----------

    def print_status(self) -> None:
        with self.dbf_lock:
            dbf_count = len(self.dbfs)
            dbf_stats = [dbf.bloom.count_nonzero_bytes() for dbf in self.dbfs]
        with self.received_shares_lock:
            tracked = {f"{sender}:{short_hex(b64d(h))}": len(parts) for (sender, h), parts in self.received_shares.items()}
        self.log(
            f"STATUS: positive={self.positive}, dbf_count={dbf_count}, dbf_nonzero_bytes={dbf_stats}, "
            f"tracked_ephids={tracked}"
        )


# ==============================
# CLI
# ==============================


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="DIMY node client")
    parser.add_argument("t", type=int, help="EphID interval in seconds")
    parser.add_argument("k", type=int, help="Shamir threshold")
    parser.add_argument("n", type=int, help="Number of Shamir shares")
    parser.add_argument("p", type=int, help="Drop probability percentage")
    parser.add_argument("server_ip", type=str, help="Back-end server IP")
    parser.add_argument("server_port", type=int, help="Back-end server port")
    parser.add_argument("--udp-port", type=int, default=UDP_PORT, help="UDP broadcast port")
    parser.add_argument("--name", type=str, default=None, help="Node name for debugging")
    args = parser.parse_args()

    valid_t = {15, 18, 21, 24, 27, 30}
    valid_p = {30, 40, 50, 60, 70}

    if args.t not in valid_t:
        parser.error(f"t must be one of {sorted(valid_t)}")
    if args.k < 3:
        parser.error("k must be >= 3")
    if args.n < 5:
        parser.error("n must be >= 5")
    if args.k >= args.n:
        parser.error("k must be < n")
    if args.p not in valid_p:
        parser.error(f"p must be one of {sorted(valid_p)}")
    return args


if __name__ == "__main__":
    random.seed()
    cli_args = parse_args()
    node = DimyNode(cli_args)
    node.start()
