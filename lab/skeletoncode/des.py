#!/usr/bin/env python3
"""
COMP4337/9337 Lab 1 - Part A
DES-CBC file encryption/decryption tool with PKCS#7 padding.

Usage:
  python3 des.py {encrypt,decrypt} key iv inputfile outputfile

  - key: 16 hex chars (8 bytes) for DES
  - iv : 16 hex chars (8 bytes) for DES-CBC IV

Environment:
  - Uses pycryptodomex (Cryptodome.*) as required on CSE systems.
"""

import sys
import os
import binascii

from Cryptodome.Cipher import DES
from Cryptodome.Util.Padding import pad, unpad

DES_BLOCK_SIZE = 8


def eprint(msg: str) -> None:
    print(f"Error: {msg}", file=sys.stderr)


def usage_exit() -> None:
    eprint("Usage: python3 des.py {encrypt,decrypt} key iv inputfile outputfile")
    eprint("  key and iv must be hexadecimal strings of length 16 (8 bytes).")
    sys.exit(1)


def hex_to_bytes(hex_str: str, name: str) -> bytes:
    """Convert hex string to bytes with strict validation."""
    if len(hex_str) != 16:
        raise ValueError(f"{name} must be 16 hex characters (8 bytes).")
    try:
        b = binascii.unhexlify(hex_str)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} must be a valid hexadecimal string.")
    if len(b) != DES_BLOCK_SIZE:
        raise ValueError(f"{name} must decode to exactly 8 bytes.")
    return b


def read_file(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def write_file(path: str, data: bytes) -> None:
    out_dir = os.path.dirname(os.path.abspath(path))
    if out_dir and not os.path.exists(out_dir):
        raise FileNotFoundError(f"Output directory does not exist: {out_dir}")
    with open(path, "wb") as f:
        f.write(data)


def encrypt_file(key_b: bytes, iv_b: bytes, in_path: str, out_path: str) -> None:
    plaintext = read_file(in_path)
    padded = pad(plaintext, DES_BLOCK_SIZE)  # PKCS#7
    cipher = DES.new(key_b, DES.MODE_CBC, iv=iv_b)
    ciphertext = cipher.encrypt(padded)
    write_file(out_path, ciphertext)


def decrypt_file(key_b: bytes, iv_b: bytes, in_path: str, out_path: str) -> None:
    ciphertext = read_file(in_path)

    # CBC ciphertext must be non-empty and a multiple of block size
    if len(ciphertext) == 0 or (len(ciphertext) % DES_BLOCK_SIZE) != 0:
        raise ValueError("Ciphertext length must be a non-empty multiple of 8 bytes (DES block size).")

    cipher = DES.new(key_b, DES.MODE_CBC, iv=iv_b)
    padded_plain = cipher.decrypt(ciphertext)

    try:
        plaintext = unpad(padded_plain, DES_BLOCK_SIZE)  # PKCS#7 remove
    except ValueError:
        raise ValueError("Invalid padding. Wrong key/IV or corrupted ciphertext.")

    write_file(out_path, plaintext)


def main() -> None:
    if len(sys.argv) != 6:
        usage_exit()

    mode = sys.argv[1].strip().lower()
    key_hex = sys.argv[2].strip().lower()
    iv_hex = sys.argv[3].strip().lower()
    in_path = sys.argv[4]
    out_path = sys.argv[5]

    if mode not in {"encrypt", "decrypt"}:
        eprint("First argument must be either 'encrypt' or 'decrypt'.")
        usage_exit()

    if not os.path.isfile(in_path):
        eprint(f"Input file not found: {in_path}")
        sys.exit(1)

    try:
        key_b = hex_to_bytes(key_hex, "key")
        iv_b = hex_to_bytes(iv_hex, "iv")
    except ValueError as ex:
        eprint(str(ex))
        sys.exit(1)

    try:
        if mode == "encrypt":
            encrypt_file(key_b, iv_b, in_path, out_path)
        else:
            decrypt_file(key_b, iv_b, in_path, out_path)
    except (FileNotFoundError, PermissionError) as ex:
        eprint(str(ex))
        sys.exit(1)
    except ValueError as ex:
        eprint(str(ex))
        sys.exit(1)
    except Exception as ex:
        eprint(f"Unexpected error: {ex}")
        sys.exit(1)


if __name__ == "__main__":
    main()