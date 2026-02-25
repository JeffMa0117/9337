"""
A simple example of AES encryption and decryption in CBC mode.

v1.2 Feb 2026
"""

from Cryptodome.Cipher import AES
from Cryptodome import Random

# AES uses a 16-byte (128-bit) block size,
# and supports key sizes of 128, 192, or 256 bits;
# we use a key size of 128 bits as well (AES-128)
key = Random.get_random_bytes(AES.key_size[0])
iv = Random.get_random_bytes(AES.block_size)

print("=" * 80)
print("Key used:", key.hex())
print("IV used :", iv.hex())
print("=" * 80)

encrypt_cipher = AES.new(key, AES.MODE_CBC, iv)
decrypt_cipher = AES.new(key, AES.MODE_CBC, iv)

# Exactly one block (16 bytes) to avoid padding
plaintext = b"hello world 1234"
print("Plaintext:", plaintext.decode("utf-8"))

ciphertext = encrypt_cipher.encrypt(plaintext)
print("Ciphertext:", ciphertext)

decrypted_plaintext = decrypt_cipher.decrypt(ciphertext)
print("Decrypted plaintext:", decrypted_plaintext.decode("utf-8"))
print("=" * 80)
