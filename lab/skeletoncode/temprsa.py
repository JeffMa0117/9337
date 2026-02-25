"""
A simple example of RSA encryption and decryption using OAEP padding.

v1.2 Feb 2026
"""

from Cryptodome.PublicKey import RSA
from Cryptodome.Cipher import PKCS1_OAEP

# Generate an RSA key pair (public + private) with a 1024-bit key size
private_key = RSA.generate(1024)
public_key = private_key.publickey()

print("=" * 80)
print(private_key.export_key().decode("utf-8"))
print(public_key.export_key().decode("utf-8"))
print("=" * 80)

# Encrypt using the public key, decrypt using the private key
encrypt_cipher = PKCS1_OAEP.new(public_key)
decrypt_cipher = PKCS1_OAEP.new(private_key)

plaintext = b"abcdefghijklmnopqrst"
print("Plaintext:", plaintext.decode("utf-8"))

ciphertext = encrypt_cipher.encrypt(plaintext)
print("Ciphertext:", ciphertext)

decrypted_plaintext = decrypt_cipher.decrypt(ciphertext)
print("Decrypted plaintext:", decrypted_plaintext.decode("utf-8"))
print("=" * 80)
