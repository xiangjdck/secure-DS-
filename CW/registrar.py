"""
SCCM6510: Secure Distributed Systems
Lab 2, Task 1 - Registrar (registrar.py)

    Question 1 [Essential] -> register_voter(), load_voters()
    Question 3 [Essential] -> generate_voter_keys()

The registrar and the server both need to see the same voter list, so
this skeleton keeps it in a shared JSON file (VOTERS_FILE) rather than
running the registrar as its own network service. Run registrar.py to
register voters and generate their keys before starting client.py or
server.py.

Available in your environment (no installation needed):
    ecdsa          - a small library purpose-built for ECDSA, used
                     below
    cryptography   - the pyca library ("cryptography.io"); can do the
                     same job, an alternative is shown in the comments
    pycryptodome   - the "Crypto" package; also supports ECDSA if you
                     would rather use it for consistency with your
                     Lab 1 RSA code
"""

import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
VOTERS_FILE = "voters.json"
PRIVATE_KEY_TEMPLATE = "voter_{voter_id}_private.pem"


# ---------------------------------------------------------------------------
# QUESTION 1 [Essential]
# ---------------------------------------------------------------------------
# Build a registrar that:
#   - registers new voters and assigns a unique voter identifier to each
#     one (the registrar assigns this, the voter does not choose it)
#   - stores a list of eligible voters
#   - publishes that list so the server can check it (this skeleton
#     does that through VOTERS_FILE, which server.py will also read)
#
# Suggested structure:
#   - load_voters() reads VOTERS_FILE and returns a dict of
#     {voter_id: {"public_key": ...}}, or an empty dict if the file
#     does not exist yet
#   - save_voters(voters) writes that dict back to VOTERS_FILE
#   - register_voter() picks a new unique voter ID (e.g. an incrementing
#     number, or uuid.uuid4()), adds an entry for it, saves the file,
#     and returns the new ID
#
# At this stage the "public_key" field can be left empty or omitted;
# Question 3 below is what actually populates it.

def load_voters():
    """Load registered voters from JSON file."""
    if not os.path.exists(VOTERS_FILE):
        return {}

    with open(VOTERS_FILE, "r") as file:
        return json.load(file)


def save_voters(voters):
    """Save registered voters to JSON file."""
    with open(VOTERS_FILE, "w") as file:
        json.dump(voters, file, indent=4)


def register_voter():
    """Register a new voter and return their voter ID."""
    voters = load_voters()

    voter_id = f"VOTER{len(voters) + 1:03d}"

    voters[voter_id] = {}

    save_voters(voters)

    return voter_id


# ---------------------------------------------------------------------------
# QUESTION 3 [Essential]
# ---------------------------------------------------------------------------
# Extend the registrar to generate an ECDSA key pair for each registered
# voter. Your implementation should:
#   - generate one key pair per voter
#   - store the PUBLIC key in VOTERS_FILE, so the server can look it up
#     by voter ID when verifying a signature
#   - make the PRIVATE key available to the voter, for now by saving it
#     to a file named after their voter ID (PRIVATE_KEY_TEMPLATE) - as
#     in Lab 1, treat secure key distribution as a solved problem here;
#     Question 7 revisits that assumption

# client.py (Question 4) will need to load the matching
# private key file, and server.py (Question 4) will need to load the
# public key out of VOTERS_FILE, so keep the PEM format consistent
# between whichever library you use here and whichever you use there.


def generate_voter_keys(voter_id):
    """Generate an ECDSA key pair for a voter."""

    # Load registered voters
    voters = load_voters()

    if voter_id not in voters:
        raise ValueError("Voter is not registered")

    # Generate ECDSA private key
    private_key = ec.generate_private_key(
        ec.SECP256R1()
    )

    # Get public key
    public_key = private_key.public_key()

    # Save private key in PEM format
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    private_key_file = PRIVATE_KEY_TEMPLATE.format(
        voter_id=voter_id
    )

    with open(private_key_file, "wb") as file:
        file.write(private_key_pem)

    # Convert public key to PEM format
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    # Store public key in voters.json
    voters[voter_id]["public_key"] = public_key_pem

    save_voters(voters)

    print("ECDSA keys generated successfully!")
    print("Voter ID:", voter_id)
    print("Private key saved:", private_key_file)



if __name__ == "__main__":
    voter_id = register_voter()

    print("Voter registered successfully!")
    print("Voter ID:", voter_id)

    generate_voter_keys(voter_id)
