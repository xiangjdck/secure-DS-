
import json

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from Crypto.Protocol.SecretSharing import Shamir

PUBLIC_KEY_PATH = "tallier_public.pem"
KEY_SHARE_TEMPLATE = "key_share_{index}.json"

SHARE_THRESHOLD = 2
SHARE_COUNT = 3


# Split data into 16-byte chunks with PKCS7-style padding
def chunk_bytes(data, size=16):
    pad_len = size - (len(data) % size)
    padded_data = data + bytes([pad_len]) * pad_len

    chunks = [
        padded_data[i:i + size]
        for i in range(0, len(padded_data), size)
    ]

    return chunks


# Restore the original data from padded chunks
def unchunk_bytes(chunks):
    data = b"".join(chunks)

    if not data:
        raise ValueError("Empty data")

    pad_len = data[-1]

    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")

    return data[:-pad_len]


# Generate RSA keys and split the private key
def generate_and_split_key():

    # 1. Generate a 2048-bit RSA key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    # 2. Save the public key in PEM format
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_pem)

    # 3. Export private key to memory only
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # 4. Split private key into 16-byte chunks
    chunks = chunk_bytes(private_pem)

    # 5. Prepare storage for each tallier's shares
    all_shares = [[] for _ in range(SHARE_COUNT)]

    # 6. Apply Shamir Secret Sharing to every chunk
    for chunk in chunks:

        shares = Shamir.split(
            SHARE_THRESHOLD,
            SHARE_COUNT,
            chunk
        )

        for share_index, share_bytes in shares:
            all_shares[share_index - 1].append(
                share_bytes.hex()
            )

    # 7. Save each tallier's complete share
    for i in range(SHARE_COUNT):

        share_data = {
            "share_index": i + 1,
            "chunks": all_shares[i]
        }

        filename = KEY_SHARE_TEMPLATE.format(
            index=i + 1
        )

        with open(filename, "w") as f:
            json.dump(share_data, f, indent=4)

        print(f"Created {filename}")

    print("RSA key generation completed!")
    print(f"Threshold: {SHARE_THRESHOLD}")
    print(f"Total shares: {SHARE_COUNT}")


if __name__ == "__main__":
    generate_and_split_key()
