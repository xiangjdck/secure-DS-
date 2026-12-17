
import base64
import json
import os
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

from audit_log import log_event


HOST = "127.0.0.1"
PORT = 5000

VOTERS_FILE = "voters.json"

TALLIER_URLS = [
    "http://127.0.0.1:6001",
    "http://127.0.0.1:6002",
    "http://127.0.0.1:6003"
]

ELECTION_NOT_STARTED = "not_started"
ELECTION_OPEN = "open"
ELECTION_CLOSED = "closed"

election_state = ELECTION_NOT_STARTED

vote_count = 0

# Prevent the same voter from voting more than once.
# This set is held in memory while the server is running.
voted_ids = set()

_lock = threading.Lock()


# --------------------------------------------------
# Load registered voters
# --------------------------------------------------
def _load_voters():

    if not os.path.exists(VOTERS_FILE):
        return {}

    with open(VOTERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


# --------------------------------------------------
# Forward encrypted ballot to all Talliers
# --------------------------------------------------
def forward_to_talliers(ciphertext_b64):

    accepted = 0

    for url in TALLIER_URLS:

        try:
            response = requests.post(
                url + "/ballot",
                json={"ciphertext": ciphertext_b64},
                timeout=5
            )

            if response.status_code == 201:
                accepted += 1

        except requests.exceptions.RequestException:
            continue

    return accepted


# --------------------------------------------------
# Voting server request handler
# --------------------------------------------------
class VotingHandler(BaseHTTPRequestHandler):

    def do_POST(self):

        if self.path == "/vote":
            self.do_vote()

        elif self.path == "/election/open":
            self.do_open_election()

        elif self.path == "/election/close":
            self.do_close_election()

        else:
            self.send_error(404)

    def do_GET(self):

        if self.path == "/result":
            self.do_result()

        elif self.path == "/status":
            self.do_status()

        else:
            self.send_error(404)

    # Read JSON request body
    def _read_json_body(self):

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""

        try:
            return json.loads(raw)

        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

    # Send JSON response
    def _send_json(self, status, payload):

        body = json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        self.wfile.write(body)

    # --------------------------------------------------
    # Election status
    # --------------------------------------------------
    def do_status(self):

        with _lock:
            state = election_state

        self._send_json(200, {
            "state": state
        })

    # --------------------------------------------------
    # Open election
    # --------------------------------------------------
    def do_open_election(self):

        global election_state

        with _lock:

            if election_state == ELECTION_NOT_STARTED:

                election_state = ELECTION_OPEN
                outcome = "success"
                status = 200

            else:

                outcome = f"rejected: election is {election_state}"
                status = 409

            state = election_state

        log_event(
            "election_opened",
            "admin",
            outcome
        )

        self._send_json(status, {
            "state": state,
            "message": outcome
        })

    # --------------------------------------------------
    # Close election
    # --------------------------------------------------
    def do_close_election(self):

        global election_state

        with _lock:

            if election_state == ELECTION_OPEN:

                election_state = ELECTION_CLOSED
                outcome = "success"
                status = 200

            else:

                outcome = f"rejected: election is {election_state}"
                status = 409

            state = election_state

        log_event(
            "election_closed",
            "admin",
            outcome
        )

        self._send_json(status, {
            "state": state,
            "message": outcome
        })

    # --------------------------------------------------
    # Submit vote
    # --------------------------------------------------
    def do_vote(self):

        global vote_count

        # 1. Check election state first
        with _lock:
            state = election_state

        if state != ELECTION_OPEN:

            data = self._read_json_body()
            voter_id = (
                data.get("voter_id")
                if isinstance(data, dict)
                else None
            )

            log_event(
                "vote_rejected",
                voter_id,
                "election not open"
            )

            self._send_json(403, {
                "error": "Election is not open",
                "state": state
            })

            return

        # 2. Read request body
        data = self._read_json_body()

        if not isinstance(data, dict):

            log_event(
                "vote_rejected",
                None,
                "invalid JSON request"
            )

            self._send_json(400, {
                "error": "Invalid JSON request"
            })

            return

        voter_id = data.get("voter_id")
        ciphertext_b64 = data.get("ciphertext")
        signature_b64 = data.get("signature")

        if not all([
            isinstance(voter_id, str),
            isinstance(ciphertext_b64, str),
            isinstance(signature_b64, str)
        ]):

            log_event(
                "vote_rejected",
                voter_id,
                "missing or invalid fields"
            )

            self._send_json(400, {
                "error": "Missing or invalid fields"
            })

            return

        # 3. Decode Base64 values
        try:

            ciphertext = base64.b64decode(
                ciphertext_b64,
                validate=True
            )

            signature = base64.b64decode(
                signature_b64,
                validate=True
            )

            if not ciphertext or not signature:
                raise ValueError("Empty ciphertext or signature")

        except (ValueError, TypeError):

            log_event(
                "vote_rejected",
                voter_id,
                "invalid Base64 data"
            )

            self._send_json(400, {
                "error": "Invalid Base64 data"
            })

            return

        # 4. Check voter eligibility
        try:
            voters = _load_voters()

        except (OSError, json.JSONDecodeError):

            self._send_json(500, {
                "error": "Could not load voter registry"
            })

            return

        if voter_id not in voters:

            log_event(
                "vote_rejected",
                voter_id,
                "unregistered voter"
            )

            self._send_json(403, {
                "error": "Voter is not registered"
            })

            return

        # 5. Check duplicate voting
        with _lock:

            if voter_id in voted_ids:

                duplicate = True

            else:

                duplicate = False

        if duplicate:

            log_event(
                "vote_rejected",
                voter_id,
                "duplicate vote"
            )

            self._send_json(409, {
                "error": "This voter has already voted"
            })

            return

        # 6. Verify ECDSA signature
        try:

            public_key_pem = voters[voter_id]["public_key"]

            public_key = serialization.load_pem_public_key(
                public_key_pem.encode("utf-8")
            )

            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise ValueError("Invalid public key type")

            public_key.verify(
                signature,
                ciphertext,
                ec.ECDSA(hashes.SHA256())
            )

        except InvalidSignature:

            log_event(
                "vote_rejected",
                voter_id,
                "invalid signature"
            )

            self._send_json(403, {
                "error": "Invalid digital signature"
            })

            return

        except (KeyError, ValueError, TypeError):

            log_event(
                "vote_rejected",
                voter_id,
                "invalid public key or signature data"
            )

            self._send_json(400, {
                "error": "Invalid voter public key or signature data"
            })

            return

        # 7. Reserve voter ID atomically
        with _lock:

            if election_state != ELECTION_OPEN:

                state_changed = True
                duplicate = False

            elif voter_id in voted_ids:

                state_changed = False
                duplicate = True

            else:

                state_changed = False
                duplicate = False
                voted_ids.add(voter_id)

        if state_changed:

            log_event(
                "vote_rejected",
                voter_id,
                "election not open"
            )

            self._send_json(403, {
                "error": "Election is not open"
            })

            return

        if duplicate:

            log_event(
                "vote_rejected",
                voter_id,
                "duplicate vote"
            )

            self._send_json(409, {
                "error": "This voter has already voted"
            })

            return

        # 8. Forward ballot to Talliers
        accepted = forward_to_talliers(ciphertext_b64)

        if accepted == 0:

            with _lock:
                voted_ids.discard(voter_id)

            log_event(
                "vote_rejected",
                voter_id,
                "no tallier accepted the ballot"
            )

            self._send_json(503, {
                "error": "No tallier accepted the ballot"
            })

            return

        # 9. Count accepted ballot
        with _lock:
            vote_count += 1

        log_event(
            "vote_submitted",
            voter_id,
            "success",
            talliers_accepted=accepted
        )

        self._send_json(201, {
            "message": "Vote accepted",
            "talliers_accepted": accepted
        })

    # --------------------------------------------------
    # Return election progress
    # --------------------------------------------------
    def do_result(self):

        with _lock:
            state = election_state
            count = vote_count

        if state != ELECTION_CLOSED:

            self._send_json(403, {
                "error": "Results are only available after election closes",
                "state": state
            })

            return

        self._send_json(200, {
            "state": state,
            "ballots_received": count,
            "message": "Final tally is generated by the tallier."
        })

    def log_message(self, format, *args):
        pass


# --------------------------------------------------
# Start voting server
# --------------------------------------------------
if __name__ == "__main__":

    server = ThreadingHTTPServer(
        (HOST, PORT),
        VotingHandler
    )

    print(
        f"Voting server listening on http://{HOST}:{PORT}"
    )

    server.serve_forever()
