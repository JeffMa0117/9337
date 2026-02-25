"""
A simple example of DES encryption and decryption in CBC mode.

v1.2 Feb 2026
"""

from Cryptodome.Cipher import DES
from Cryptodome import Random

# DES uses a 64-bit (8-byte) block size and a key size of 64 bits
# (56 bits effective, 8 bits were used for integrity, but are now ignored)
key = Random.get_random_bytes(DES.key_size)
iv = Random.get_random_bytes(DES.block_size)

print("=" * 80)
print("Key used:", key.hex())
print("IV used :", iv.hex())
print("=" * 80)

encrypt_cipher = DES.new(key, DES.MODE_CBC, iv)
decrypt_cipher = DES.new(key, DES.MODE_CBC, iv)

# Exactly one block (8 bytes) to avoid padding
plaintext = b"abcdefgh"
print("Plaintext:", plaintext.decode("utf-8"))

ciphertext = encrypt_cipher.encrypt(plaintext)
print("Ciphertext:", ciphertext)

decrypted_plaintext = decrypt_cipher.decrypt(ciphertext)
print("Decrypted plaintext:", decrypted_plaintext.decode("utf-8"))
print("=" * 80)
