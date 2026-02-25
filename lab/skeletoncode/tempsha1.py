"""
A simple example of computing a SHA-1 message digest.

v1.2 Feb 2026
"""

import hashlib

print("=" * 80)

# Message to be hashed
message = b"SHA1 clear text"
print("Message:", message.decode("utf-8"))

# Compute SHA-1 digest
sha1_hasher = hashlib.sha1()
sha1_hasher.update(message)

digest = sha1_hasher.hexdigest()

print("SHA-1 digest (hex):", digest)
print("=" * 80)
