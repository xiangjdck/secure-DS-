
import base64
import json
import sys
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from Crypto.Protocol.SecretSharing import Shamir

HOST = "127.0.0.1"
SERVER_URL = "http://127.0.0.1:5000"

TALLIER_URLS = [
    "http://127.0.0.1:6001",
    "http://127.0.0.1:6002",
    "http://127.0.0.1:6003"
]

SHARE_THRESHOLD = 2
KEY_SHARE_TEMPLATE = "key_share_{index}.json"

stored_ballots = []
own_key_share = None


# --------------------------------------------------
# Restore original data from 16-byte chunks
# --------------------------------------------------
def unchunk_bytes(chunks):
    data = b"".join(chunks)

    if not data:
        raise ValueError("No chunks provided")

    pad_len = data[-1]

    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding")

    return data[:-pad_len]


# --------------------------------------------------
# Tallier storage server
# --------------------------------------------------
class TallierHandler(BaseHTTPRequestHandler):

    def do_POST(self):
        if self.path == "/ballot":
            self.receive_ballot()
        else:
            self.send_error(404)

    def do_GET(self):
        if self.path == "/ballots":
            self.list_ballots()
        elif self.path == "/key-share":
            self.get_key_share()
        else:
            self.send_error(404)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""

        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    def _send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        self.wfile.write(body)

    # Receive an encrypted ballot
    def receive_ballot(self):
        data = self._read_json_body()

        if not isinstance(data, dict):
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        ciphertext = data.get("ciphertext")

        if not isinstance(ciphertext, str) or not ciphertext:
            self._send_json(400, {"error": "Missing ciphertext"})
            return

        try:
            base64.b64decode(ciphertext, validate=True)
        except Exception:
            self._send_json(400, {"error": "Invalid Base64 ciphertext"})
            return

        stored_ballots.append(ciphertext)

        self._send_json(201, {
            "message": "Ballot received"
        })

    # Return all stored ballots
    def list_ballots(self):
        self._send_json(200, {
            "ballots": stored_ballots
        })

    # Return this Tallier's key share
    def get_key_share(self):
        if own_key_share is None:
            self._send_json(500, {
                "error": "Key share not loaded"
            })
            return

        self._send_json(200, own_key_share)

    def log_message(self, format, *args):
        pass


# --------------------------------------------------
# Query election state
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
# Fetch ballots from an available Tallier
# --------------------------------------------------
def fetch_ballots_from_any_tallier():

    for url in TALLIER_URLS:
        try:
            response = requests.get(
                url + "/ballots",
                timeout=5
            )

            response.raise_for_status()

            data = response.json()

            ballots = data.get("ballots")

            if isinstance(ballots, list):
                return ballots

        except (
            requests.exceptions.RequestException,
            ValueError
        ):
            continue

    return []


# --------------------------------------------------
# Fetch one Tallier's key share
# --------------------------------------------------
def fetch_key_share(tallier_url):

    try:
        response = requests.get(
            tallier_url + "/key-share",
            timeout=5
        )

        response.raise_for_status()

        data = response.json()

        if (
            not isinstance(data, dict)
            or not isinstance(data.get("share_index"), int)
            or not isinstance(data.get("chunks"), list)
        ):
            return None

        return data

    except (
        requests.exceptions.RequestException,
        ValueError
    ):
        return None


# --------------------------------------------------
# Reconstruct RSA private key using Shamir
# --------------------------------------------------
def reconstruct_private_key(key_shares):

    if len(key_shares) < SHARE_THRESHOLD:
        raise ValueError("Not enough key shares")

    # Use the first two shares
    selected_shares = key_shares[:SHARE_THRESHOLD]

    first_chunks = selected_shares[0]["chunks"]

    if not first_chunks:
        raise ValueError("Empty key share")

    if any(
        len(share["chunks"]) != len(first_chunks)
        for share in selected_shares
    ):
        raise ValueError("Inconsistent chunk counts")

    recovered_chunks = []

    for chunk_index in range(len(first_chunks)):

        chunk_shares = []

        for share in selected_shares:
            share_index = share["share_index"]

            chunk_bytes = bytes.fromhex(
                share["chunks"][chunk_index]
            )

            chunk_shares.append(
                (share_index, chunk_bytes)
            )

        recovered_chunk = Shamir.combine(chunk_shares)

        recovered_chunks.append(recovered_chunk)

    private_pem = unchunk_bytes(recovered_chunks)

    private_key = serialization.load_pem_private_key(
        private_pem,
        password=None
    )

    return private_key


# --------------------------------------------------
# Decrypt one encrypted ballot
# --------------------------------------------------
def decrypt_ballot(ciphertext_b64, private_key):

    ciphertext = base64.b64decode(
        ciphertext_b64,
        validate=True
    )

    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return plaintext.decode("utf-8")


# --------------------------------------------------
# Run the election tally
# --------------------------------------------------
def run_tally():

    # 1. Election must be closed
    state = get_election_state()

    if state != "closed":
        print(
            "Cannot tally: election state is",
            state
        )
        return

    print("Election is closed. Starting tally...")

    # 2. Fetch encrypted ballots
    ballots = fetch_ballots_from_any_tallier()

    print("Encrypted ballots received:", len(ballots))

    # 3. Collect at least two key shares
    key_shares = []

    for url in TALLIER_URLS:

        share = fetch_key_share(url)

        if share is not None:
            key_shares.append(share)

        if len(key_shares) >= SHARE_THRESHOLD:
            break

    if len(key_shares) < SHARE_THRESHOLD:
        print("Error: Not enough key shares available.")
        return

    # 4. Reconstruct private key
    try:
        private_key = reconstruct_private_key(key_shares)
        print("RSA private key reconstructed successfully!")

    except Exception as error:
        print("Key reconstruction failed:", error)
        return

    # 5. Decrypt and count votes
    results = Counter()

    for ciphertext in ballots:

        try:
            candidate = decrypt_ballot(
                ciphertext,
                private_key
            )

            results[candidate] += 1

        except Exception as error:
            print("Failed to decrypt a ballot:", error)

    # 6. Print results
    print("\n========== ELECTION RESULTS ==========")

    for candidate in ["Alice", "Bob", "Carol"]:
        print(f"{candidate}: {results[candidate]} votes")

    print("Total votes:", sum(results.values()))

    print("======================================")


# --------------------------------------------------
# Start one Tallier instance
# --------------------------------------------------
def serve(share_index):

    global own_key_share

    if share_index not in [1, 2, 3]:
        raise ValueError("Share index must be 1, 2 or 3")

    filename = KEY_SHARE_TEMPLATE.format(
        index=share_index
    )

    with open(filename, "r") as f:
        own_key_share = json.load(f)

    if own_key_share.get("share_index") != share_index:
        raise ValueError("Key share index does not match")

    port = int(
        TALLIER_URLS[share_index - 1].rsplit(":", 1)[1]
    )

    server = HTTPServer(
        (HOST, port),
        TallierHandler
    )

    print(
        f"Tallier #{share_index} listening on "
        f"http://{HOST}:{port}"
    )

    server.serve_forever()


# --------------------------------------------------
# Main entry point
# --------------------------------------------------
if __name__ == "__main__":

    if len(sys.argv) < 2:
        print(
            "usage: python tallier.py "
            "serve <share_index> | python tallier.py tally"
        )
        sys.exit(1)

    if sys.argv[1] == "serve":

        if len(sys.argv) != 3:
            print("Please provide a share index: 1, 2 or 3")
            sys.exit(1)

        try:
            serve(int(sys.argv[2]))
        except (ValueError, FileNotFoundError) as error:
            print("Error:", error)
            sys.exit(1)

    elif sys.argv[1] == "tally":

        run_tally()

    else:
        print("Unknown mode:", sys.argv[1])
        sys.exit(1)
