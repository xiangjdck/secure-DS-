
import base64
import sys
import requests

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, ec


SERVER_URL = "http://127.0.0.1:5000"

TALLIER_PUBLIC_KEY_PATH = "tallier_public.pem"

PRIVATE_KEY_TEMPLATE = "voter_{voter_id}_private.pem"

CANDIDATES = ["Alice", "Bob", "Carol"]


# --------------------------------------------------
# Get current election state
# --------------------------------------------------
def get_election_state():

    try:
        response = requests.get(
            SERVER_URL + "/status",
            timeout=5
        )

        response.raise_for_status()

        return response.json().get("state")

    except requests.exceptions.RequestException:
        return None


# --------------------------------------------------
# Encrypt vote using Tallier's RSA public key
# --------------------------------------------------
def encrypt_vote(candidate):

    if candidate not in CANDIDATES:
        raise ValueError("Invalid candidate")

    with open(TALLIER_PUBLIC_KEY_PATH, "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read()
        )

    ciphertext = public_key.encrypt(
        candidate.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext


# --------------------------------------------------
# Sign encrypted vote using voter's ECDSA private key
# --------------------------------------------------
def sign_vote(voter_id, ciphertext):

    private_key_path = PRIVATE_KEY_TEMPLATE.format(
        voter_id=voter_id
    )

    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
        )

    signature = private_key.sign(
        ciphertext,
        ec.ECDSA(hashes.SHA256())
    )

    return signature


# --------------------------------------------------
# Submit encrypted and signed vote
# --------------------------------------------------
def submit_vote(candidate, voter_id=None):

    # 1. Check election state
    state = get_election_state()

    if state != "open":
        print("Cannot vote. Election state:", state)
        return

    if not voter_id:
        print("Error: voter ID is required.")
        return

    # 2. Validate candidate
    if candidate not in CANDIDATES:
        print("Error: invalid candidate.")
        print("Available candidates:", CANDIDATES)
        return

    try:
        # 3. Encrypt candidate
        ciphertext = encrypt_vote(candidate)

        # 4. Sign ciphertext
        signature = sign_vote(voter_id, ciphertext)

        # 5. Encode binary data as Base64
        ciphertext_b64 = base64.b64encode(
            ciphertext
        ).decode("utf-8")

        signature_b64 = base64.b64encode(
            signature
        ).decode("utf-8")

        # 6. Prepare request
        payload = {
            "voter_id": voter_id,
            "ciphertext": ciphertext_b64,
            "signature": signature_b64
        }

        # 7. Send to voting server
        response = requests.post(
            SERVER_URL + "/vote",
            json=payload,
            timeout=10
        )

        print("HTTP status:", response.status_code)
        print("Server response:", response.json())

    except FileNotFoundError as error:
        print("Key file not found:", error)

    except ValueError as error:
        print("Invalid input or key:", error)

    except requests.exceptions.RequestException as error:
        print("Could not contact voting server:", error)


# --------------------------------------------------
# Get final election result
# --------------------------------------------------
def get_result():

    state = get_election_state()

    if state != "closed":
        print("Cannot get results. Election state:", state)
        return

    try:
        response = requests.get(
            SERVER_URL + "/result",
            timeout=5
        )

        response.raise_for_status()

        print("Server response:", response.json())

    except requests.exceptions.RequestException as error:
        print("Could not get results:", error)


# --------------------------------------------------
# Command-line interface
# --------------------------------------------------
if __name__ == "__main__":

    if len(sys.argv) == 4 and sys.argv[1] == "vote":

        voter_id = sys.argv[2]
        candidate = sys.argv[3]

        submit_vote(candidate, voter_id)

    elif len(sys.argv) == 2 and sys.argv[1] == "result":

        get_result()

    else:

        print("Usage:")
        print("  python client.py vote <voter_id> <candidate>")
        print("  python client.py result")

        sys.exit(1)
