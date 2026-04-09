#!/usr/bin/env python3
"""
DIMY back-end server for COMP4337/9337 assignment.

Responsibilities:
- Listen on TCP port 55000 (or a supplied port)
- Accept CBF uploads from positive nodes
- Accept QBF queries from nodes
- Match QBF against all stored CBFs
- Return 'matched' or 'not matched'

Protocol:
The client sends one JSON object terminated by a newline.
Supported request types:
- CBF: upload a contact bloom filter
- QBF: submit a query bloom filter for matching

This implementation is intentionally simple and assignment-friendly.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import threading
import time
from dataclasses import dataclass
from typing import List

TCP_BUFFER_SIZE = 65535
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 55000
DEFAULT_BACKLOG = 20
BLOOM_FILTER_HASHES = 3


# ==============================
# Helpers
# ==============================


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))



def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")



def json_dumps(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


# ==============================
# Bloom filter
# ==============================


class BloomFilter:
    def __init__(self, raw: bytes, num_hashes: int = BLOOM_FILTER_HASHES):
        self.bits = bytearray(raw)
        self.size_bytes = len(raw)
        self.num_hashes = num_hashes

    def count_nonzero_bytes(self) -> int:
        return sum(1 for b in self.bits if b != 0)


# ==============================
# Storage model
# ==============================


@dataclass
class StoredCBF:
    sender_id: str
    uploaded_at: float
    bloom: BloomFilter


# ==============================
# Server
# ==============================


class DimyServer:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lock = threading.Lock()
        self.cbfs: List[StoredCBF] = []
        self.running = True

    def log(self, message: str) -> None:
        print(f"[SERVER] {message}", flush=True)

    def start(self) -> None:
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(DEFAULT_BACKLOG)
        self.log(f"Listening on {self.host}:{self.port}")
        self.log("Waiting for DIMY nodes...")

        try:
            while self.running:
                conn, addr = self.server_socket.accept()
                thread = threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True)
                thread.start()
        except KeyboardInterrupt:
            self.log("KeyboardInterrupt received, shutting down server...")
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        self.running = False
        try:
            self.server_socket.close()
        except OSError:
            pass
        self.log("Stopped")

    def handle_client(self, conn: socket.socket, addr) -> None:
        with conn:
            try:
                raw_line = self.recv_line(conn)
                if not raw_line:
                    return
                request = json.loads(raw_line.decode("utf-8"))
            except Exception as exc:
                self.log(f"Invalid request from {addr}: {exc}")
                self.send_response(conn, {"status": "error", "message": "invalid request"})
                return

            req_type = request.get("type")
            sender_id = request.get("sender_id", "unknown")

            if req_type == "CBF":
                self.handle_cbf(conn, sender_id, request, addr)
            elif req_type == "QBF":
                self.handle_qbf(conn, sender_id, request, addr)
            else:
                self.log(f"Unknown request type from {addr}: {req_type}")
                self.send_response(conn, {"status": "error", "message": "unknown request type"})

    def handle_cbf(self, conn: socket.socket, sender_id: str, request: dict, addr) -> None:
        try:
            bloom_raw = b64d(request["bloom_b64"])
            num_hashes = int(request.get("num_hashes", BLOOM_FILTER_HASHES))
        except Exception as exc:
            self.log(f"Malformed CBF from {sender_id}@{addr}: {exc}")
            self.send_response(conn, {"status": "error", "message": "malformed CBF"})
            return

        cbf = StoredCBF(
            sender_id=sender_id,
            uploaded_at=time.time(),
            bloom=BloomFilter(bloom_raw, num_hashes),
        )

        with self.lock:
            self.cbfs.append(cbf)
            total_cbfs = len(self.cbfs)

        self.log(
            f"Task 9: Stored CBF from {sender_id}, "
            f"nonzero_bytes={cbf.bloom.count_nonzero_bytes()}, total_cbfs={total_cbfs}"
        )

        self.send_response(conn, {
            "status": "ok",
            "message": "CBF stored successfully",
            "total_cbfs": total_cbfs,
        })

    def handle_qbf(self, conn: socket.socket, sender_id: str, request: dict, addr) -> None:
        try:
            bloom_raw = b64d(request["bloom_b64"])
            num_hashes = int(request.get("num_hashes", BLOOM_FILTER_HASHES))
        except Exception as exc:
            self.log(f"Malformed QBF from {sender_id}@{addr}: {exc}")
            self.send_response(conn, {"status": "error", "message": "malformed QBF"})
            return

        qbf = BloomFilter(bloom_raw, num_hashes)
        self.log(
            f"Task 10-A: Received QBF from {sender_id}, "
            f"nonzero_bytes={qbf.count_nonzero_bytes()}"
        )

        with self.lock:
            cbf_snapshot = list(self.cbfs)

        if not cbf_snapshot:
            self.log("Task 10-C: No CBF stored yet, result = not matched")
            self.send_response(conn, {
                "status": "ok",
                "match_result": "not matched",
                "checked_cbfs": 0,
            })
            return

        matched, matched_sender = self.match_qbf_against_cbfs(qbf, cbf_snapshot)

        if matched:
            self.log(
                f"Task 10-C: QBF from {sender_id} MATCHED stored CBF from {matched_sender}"
            )
            self.send_response(conn, {
                "status": "ok",
                "match_result": "matched",
                "checked_cbfs": len(cbf_snapshot),
                "matched_with": matched_sender,
            })
        else:
            self.log(
                f"Task 10-C: QBF from {sender_id} did NOT match any stored CBF "
                f"(checked {len(cbf_snapshot)} CBFs)"
            )
            self.send_response(conn, {
                "status": "ok",
                "match_result": "not matched",
                "checked_cbfs": len(cbf_snapshot),
            })

    def match_qbf_against_cbfs(self, qbf: BloomFilter, cbfs: List[StoredCBF]):
        # Assignment-friendly set-inclusion style check:
        # if every bit set in a stored CBF is also set in QBF, we treat it as a match.
        # Equivalently: (QBF & CBF) == CBF.
        for stored in cbfs:
            if len(stored.bloom.bits) != len(qbf.bits):
                continue
            matched = True
            for q_byte, c_byte in zip(qbf.bits, stored.bloom.bits):
                if (q_byte & c_byte) != c_byte:
                    matched = False
                    break
            if matched:
                return True, stored.sender_id
        return False, None

    @staticmethod
    def recv_line(conn: socket.socket) -> bytes:
        chunks = []
        while True:
            data = conn.recv(TCP_BUFFER_SIZE)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
        raw = b"".join(chunks)
        return raw.split(b"\n", 1)[0]

    @staticmethod
    def send_response(conn: socket.socket, payload: dict) -> None:
        conn.sendall(json_dumps(payload) + b"\n")


# ==============================
# CLI
# ==============================


def parse_args():
    parser = argparse.ArgumentParser(description="DIMY back-end server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Server host/IP to bind")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Server TCP port")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    server = DimyServer(args.host, args.port)
    server.start()
