# Voting System: Part 1 README

Complete every section below. Replace anything in [square brackets] with your own answer. Lines beginning with `> Hint` are there to help you, and you may delete them before submitting.

Markers will use this file to run your system and to assess your security controls. If the instructions in Section 1 do not work as written, a marker may be unable to assess your submission, so test them on your code before you submit.

---

## 1. Running the system

### 1.1 Prerequisites

- Libraries used (only those permitted in the coursework spec): [requests、cryptography、pycryptodome ，jsonschema]
- Anything that must exist or be configured before the first run: [e.g. "run from a single folder containing all the files"; write "nothing" if nothing]

> Hint: your submission must run on SCC machines with no additional installations. If you tested it elsewhere, say so here, and check it on an SCC machine before submitting.

### 1.2 Files

| File | What it does |
|------|--------------|
| `setup.py` | Generates the election RSA key pair and splits the private key into threshold shares using Shamir's Secret Sharing. |
| `registrar.py` | Registers eligible voters and generates their ECDSA key pairs. |
| `server.py` | Receives submitted votes, verifies voter eligibility and digital signatures, and manages the election state. |
| `tallier.py` | Stores encrypted ballots, provides key shares, reconstructs the RSA private key, and tallies the final results. |
| `admin.py` | Allows the administrator to open or close the election and check its current status. |
| `client.py` | Encrypts the voter's ballot, signs it with their private key, and submits it to the voting server. |
| `audit_log.py` | Records election events and voting actions into the audit log. |
| `voters.json` | *(Generated at runtime)* Stores registered voter IDs and their corresponding public keys. |
| `voter_VOTER001_private.pem` | *(Generated at runtime)* Stores the ECDSA private key for a registered voter (e.g., `VOTER001`). |
| `tallier_public.pem` | *(Generated at runtime)* Stores the RSA public key used by the client to encrypt ballots. |
| `key_share_1.json` |  Stores the first Shamir private key share for Tallier 1. |
| `key_share_2.json` |  Stores the second Shamir private key share for Tallier 2. |
| `key_share_3.json` | Stores the third Shamir private key share for Tallier 3. |
| `audit.jsonl` |  Stores JSON-formatted audit records of system operations and cast votes. |

> Hint: list every file a marker needs to run, and mention any files your system creates while it runs (keys, voter lists, logs). Add rows as needed.

### 1.3 Running it end to end

Give every step in the order a marker should perform it, from a clean start to the final result.

> Hint: a typical order is: set up election/keys, start the long-running components, register voters, open the election, cast votes, close the election, tally. Yours may differ, but the order must be one that works.
>
> Hint: some components keep running and appear to hang once started. Say which steps leave a process running, and which terminal each step belongs in.
>
> Hint: if a step means calling a function rather than running a script, write the exact call, for example `python3 -c "from your_module import your_function; your_function()"`.
>
> Hint: include steps that show the system refusing something it should refuse, for example a second vote from the same voter, so a marker can see that behaviour working.

**Step 1: [short title]**
- Terminal: [main ]
- Run: `python setup.py`
- What it does: [generate RSA and Shamir]
- Expected response:
```
[Created key_share_1.json
Created key_share_2.json
Created key_share_3.json
RSA key generation completed!
Threshold: 2
Total shares: 3]
```

**Step 2: [activate 3 Talliers]**
- Terminal: [ split 3 new terminal,run this each one]
- Run: `[ python tallier.py serve 1
python tallier.py serve 2
python tallier.py serve 3]`
- What it does: [activate 3 Talliers ]
- Expected response:
```
[ Tallier #1 listening on http://127.0.0.1:6001
]
```

**Step 3: [run server]**
- Terminal: [ main]
- Run: `[ python server.py]`
- What it does: [ ]
- Expected response:
```
[ Voting server listening on http://127.0.0.1:5000]
```

**Step 4: [python registrar.py]**
- Terminal: [ 2]
- Run: `[ python registrar.py]`
- What it does: [ ]
- Expected response:
ECDSA keys generated successfully!
Voter ID: VOTER003
Private key saved: voter_VOTER003_private.pem
```**Step 5: []**
- Terminal: [ 2]
- Run: `[ python admin.py open]`
- What it does: [ ]
- Expected response:HTTP status: 200
Server response: {'state': 'open', 'message': 'success'}

```**Step 6: []**
- Terminal: [ 2]
- Run: `[  python admin.py status]`
- What it does: [ ]
- Expected response:
HTTP status: 200
Server response: {'state': 'open'}
```**Step 7: []**
- Terminal: [ 2]
- Run: `[python client.py vote VOTER001 Alice]`
- What it does: [vote alice ]
- Expected response:
HTTP status: 201
Server response: {'message': 'Vote accepted', 'talliers_accepted': 3}
```**Step 8: []**
- Terminal: [ 2]
- Run: `[python client.py vote VOTER002 Bob]`
- What it does: [vote Bob ]
- Expected response:HTTP status: 201
Server response: {'message': 'Vote accepted', 'talliers_accepted': 3}

```**Step 9: []**
- Terminal: [ 2]
- Run: `[python client.py vote VOTER003 Carol ]`
- What it does: [ vote Carol]
- Expected response:HTTP status: 201
Server response: {'message': 'Vote accepted', 'talliers_accepted': 3}


```

### 1.4 Stopping and resetting

- How to stop each running component: [e.g. Ctrl+C in its terminal]
- Files to delete, or commands to run, to return to a clean state before running again: [ ]

> Hint: a marker will probably run your system more than once. If leftover files from an earlier run would change the result, say how to clear them.

---


## 2. Overall design justification

[This system uses three  cryptographic controls. First, the client encrypts each candidate choice with RSA-OAEP using the tallier's public key, ensuring vote confidentiality and preventing the voting server from seeing candidate choices.
Second, following an encrypt-then-sign approach, voters sign the ciphertext with their ECDSA private key, enabling the server to verify origin and integrity without decrypting the vote.
Third, the RSA private key is split into three shares via Shamir Secret Sharing with a two-of-three threshold, which prevents any single tallier from decrypting votes.
Non-cryptographic controls included voter eligibility checks against the registry, thread-safe duplicate prevention, strict election-state transitions, and append-only audit logging to track rejected and accepted requests.
 However, limitations is in-memory storage of election state and voted IDs, which could cause the election state to be lost.
]

> Hint: explain why you chose this set of controls, how they work together rather than just alongside each other, and what you considered but chose not to include, and why. 

---

## 3. Security controls

State three cryptographic controls and three non-cryptographic controls. Each must be a distinct mechanism: one piece of code cannot be counted as two controls, even if it serves more than one purpose.

For each control, give the threat it mitigates, map that threat to one STRIDE category, explain why the control effectively mitigates the threat, and state its limitations.

> Hint: state the threat specifically: who/what does what to which asset. 
>
> Hint: if a threat seems to fit more than one STRIDE category, choose the primary one and add a sentence saying why.
>
> Hint: "why it effectively mitigates the threat" means explaining what the attacker would have to do to succeed, and why this control stops them. Naming the control is not enough.
>
> Hint: limitations means what the control does not protect against, or the conditions under which it would stop working. 

### 2.1 Cryptographic controls

**Control C1: [RSA-OAEP ballot encryption]**
- Where it is implemented: [client.py - encrypt_vote()；tallier.py - decrypt_ballot()]
- Threat mitigated: [ attacker or intermediary attempts to read the contents of a submitted ballot.]
- STRIDE category: [ Information Disclosure]
- Why it effectively mitigates the threat: [ Only someone with the corresponding RSA private key can decrypt the encrypted ballot. The private key is divided between the three Talliers, requiring two shares for reconstruction.]

**Control C2: [ECDSA Digital Signatures]**
- Where it is implemented: [client.py – sign_vote(); server.py – do_vote().]
- Threat mitigated: [ An attacker attempts to impersonate a registered voter or modify an encrypted ballot.]
- STRIDE category: [ Spoofing]
- Why it effectively mitigates the threat: [ The server verifies the signature using the registered voter's public key. An attacker without the corresponding private key cannot normally generate a valid signature.]

**Control C3: [Shamir Secret Sharing]**
- Where it is implemented: [setup.py – generate_and_split_key(); tallier.py – reconstruct_private_key().]
- Threat mitigated: [An attacker compromises one Tallier and attempts to obtain the complete RSA private key. ]
- STRIDE category: [Information Disclosure. ]
- Why it effectively mitigates the threat: [The 2of3 threshold requires at least two shares to reconstruct the private key. One compromised share is insufficient. ]

### 2.2 Non-cryptographic controls

**Control N1: [Voter Eligibility Validation]**
- Where it is implemented: [file and function]
- Threat mitigated: [An unregistered person attempts to submit a ballot. ]
- STRIDE category: [Spoofing ]
- Why it effectively mitigates the threat: [ The server checks whether the submitted voter ID exists in the registered voter list stored in voters.json.]

**Control N2: [Duplicate Voting Prevention]**
- Where it is implemented: [server.py – do_vote(), the voted-voter record and thread lock.]
- Threat mitigated: [ A registered voter attempts to submit more than one ballot.]
- STRIDE category: [Elevation of Privilege ]
- Why it effectively mitigates the threat: [ The server records voter IDs that have already voted and uses a lock to protect concurrent checks and updates.]

**Control N3: [Election State Management]**
- Where it is implemented: [server.py – do_open_election(), do_close_election() and do_vote(); admin.py]
- Threat mitigated: [An attacker attempts to submit a ballot before the election opens or after it closes. ]
- STRIDE category: [ Elevation of Privilege.]
- Why it effectively mitigates the threat: [ The server checks the election state and accepts votes only when the state is open. It also prevents tallying before the election is closed.]



