"""
A simple example of HMAC generation for a source file `lorem.txt`.

v1.2 Feb 2026
"""

import hmac
import hashlib

secret_key = b"shared-secret-key-goes-here"
source_file = "lorem.txt"

print("=" * 80)

# Create an HMAC object using SHA-1 as the hash function
hmac_calculator = hmac.new(secret_key, digestmod=hashlib.sha1)

# Process the file in blocks to support large files
with open(source_file, "rb") as f:
    while True:
        block = f.read(1024)
        if not block:
            break
        hmac_calculator.update(block)

digest = hmac_calculator.hexdigest()

print(f'HMAC generated for "{source_file}":', digest)
print("=" * 80)
