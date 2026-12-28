# Applying Re-Encryption for Data-Centric Security and Centralized Control in Distributed Big Data Systems
## Proof of Concept (PoC) Code Description

This repository is a Proof of Concept (PoC) of the proposed data-centric security system. It demonstrates the
core functionalities of the architecture: encrypted chunks whose keys are rotated by re-encryption, driven by a
central Trusted Authority. It is a research prototype, not a production system (see
[Security notes](#security-notes)).

The system is composed of three types of nodes:

* **Trusted Authority (TA)** – `TA/`: manages users and permissions, holds the chunk keys, authorizes every
  read and write, and schedules the re-encryption of chunks.
* **Worker Nodes (WN)** – `WN/`: store the encrypted chunks, serve them to authorized clients, and re-encrypt
  them on the TA's instruction without ever learning a chunk key.
* **Clients** – `Client/`: encrypt and upload data, download and decrypt it, and manage users and permissions
  through the TA.

A file is split into chunks; every chunk is encrypted with its own key material and stored on one worker
node. Clients get the chunk keys from the TA. To take a key back (the user was revoked, the access window
closed, the chunk was rewritten), the TA has the worker node re-encrypt the chunk under a new key that the
client never sees.

## Repository layout

| Path | Content |
| --- | --- |
| `aont_based_encryption/` | The cipher (C++/OpenSSL, loaded from Python with ctypes) and its micro-benchmarks |
| `common/` | Shared code: metadata model, crypto engine, request signatures, TA tokens, framed TLS sockets |
| `TA/` | Trusted Authority (Flask) |
| `WN/` | Worker node: HTTP API for the TA (Flask) + chunk upload/download sockets |
| `Client/` | Client library, interactive client, example scenario, performance test |
| `utils/` | Key and certificate generators, random input generator |
| `tests/` | Cipher unit tests and the end-to-end scenario |
| `Benchmarking/`, `performance/` | System benchmark driver and log analysis scripts |

## Setup

Requirements: Python 3.9+, `g++`, the OpenSSL headers and library (`libssl-dev` on Debian/Ubuntu).

```bash
python3 -m venv .venv && . .venv/bin/activate    # optional but recommended
bash setup.sh                                    # dependencies, cipher library, dev certificates, keys
```

`setup.sh` installs `requirements.txt`, builds `aont_based_encryption/bin/libAontBasedEncryption.so`,
creates development TLS certificates in `certs/` and the keys of the default users (`user1`: admin,
`user2`: read/write, `user3`: read-only) in `user_keys/` and `TA/keys/`. Use `bash setup.sh --users
alice:A bob:W` for other users. Keys, certificates, state and chunk data are git-ignored: never commit them.

## Running

Start the TA, then the worker nodes (they register with the TA), then a client. All in the same shell
environment, or export the variable for each:

```bash
export WN_ENROLMENT_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(16))')

python3 TA/main.py &                 # config: TA/config.yaml (default: port 5000, TLS on)
WN/start-cluster.sh                  # node1 and node2 (cluster-configs/), logs in WN/.pids/
WN/stop-cluster.sh

python3 Client/main.py user1         # interactive client (the user's key is user_keys/user1/priv.key)
python3 Client/Scenario1.py          # user1 uploads ../data/random_text, user3 downloads and compares it
```

The client library is usable directly:

```python
from Client import Client

writer, reader = Client('user1'), Client('user3')
fileId = writer.uploadFile('data/random_text', '/', 'report', 'user3', 'user1,user2')
path = reader.downloadFile(fileId)
writer.revokeUserAccess('user3', fileId)      # every chunk of the file is re-encrypted
```

## Configuration

All configuration files are YAML; relative paths resolve against the directory of the file.

**`TA/config.yaml`**

| Key | Meaning |
| --- | --- |
| `tls` | Certificate/key/CA of the TA. `enabled: false` only for isolated experiments. |
| `workerNodes.enrolmentToken` | Secret a worker node must present to register. Prefer the `WN_ENROLMENT_TOKEN` variable. |
| `auth.maxClockSkew`, `auth.tokenTtl` | Accepted clock difference of request signatures; lifetime of the tokens the TA signs for writes and re-encryptions. |
| `trusted_authority.chunkSize` | Plaintext bytes per chunk (default 1 MiB). |
| `encryption_engine.blockSize` | Cipher block size in bytes (>= 32). |
| `re_encryption.triggers.read`, `.write` | Rotate chunk keys after they were handed to a client / after a client wrote a chunk. |
| `re_encryption.scheduling.policy` | `strict`: rotate as soon as the last reader reports. `lazy`: rotate `lazyDelay` seconds after the last report, bounded by the window. `ttl-afu`: only when the window closes. |
| `re_encryption.scheduling.maxAccessWindow` | Seconds counted from the *first* release of the current chunk key. When it closes the chunk is re-encrypted whatever the clients reported. |
| `re_encryption.workers`, `retry` | Concurrent re-encryptions; retries towards an unavailable node. |
| `keyDir`, `stateDir` | TA signing keys; encrypted state (snapshot + write-ahead log). |

**`WN/config.yaml`**: `nodeId`, `advertisedHost` (address the clients use), `http.port` (API for the TA),
`socket.uploadPort`/`downloadPort` (chunk transfers), `dataDir`, `TA.host`/`port`, `TA.enrolmentToken`,
optional `TA.publicKeyFile` (pins the TA signing key), `tls`.

**`Client/config.yaml`**: `TA.host`/`port`, `tls.ca`, `keysDir` (`<keysDir>/<user>/priv.key`), `maxWorkers`
(chunks handled in parallel), `logDir`, `downloadDir`.

## Protocol

* **Clients → TA.** Every request is signed (RSA PKCS#1 v1.5 with SHA-256) over
  `v1\n{user}\n{timestamp}\n{nonce}\n{METHOD}\n{path}\n{sha256(body)}` and sent in the headers
  `X-Actor`, `X-Timestamp`, `X-Nonce`, `X-Signature`. The TA checks the signature, the timestamp
  (`maxClockSkew`) and that the nonce was not seen before, then the role and the file permission lists.
* **Worker node → TA.** The node registers with the enrolment token and gets the TA's public key.
* **TA → worker node.** The TA signs short-lived tokens (operation, user, file, chunk, expiry; for a write
  also the plaintext size and the SHA-256 of the ciphertext). The node verifies the signature and that the
  token matches the request before it stores, re-encrypts or serves anything.
* **Chunk transfers** use TCP sockets with a 4-byte length prefix for JSON messages and an 8-byte prefix for
  the ciphertext, over TLS when enabled.
* **Chunk epochs.** Every chunk has a counter that increases with each re-encryption and each write. A node
  refuses to serve a chunk with a stale epoch, and the TA uses the node's counter to recover writes and
  re-encryptions that were in flight when it stopped.

## Tests

```bash
python tests/test_cipher.py                 # cipher: round trips, randomness, shuffle uniformity, memory
python tests/e2e.py                         # TA + 2 worker nodes + 3 users on free ports (policy: strict)
python tests/e2e.py --policy lazy           # or ttl-afu
python tests/e2e.py --no-tls
```

The end-to-end test covers odd-sized files, multi-chunk files, updates, authorization, authentication and
replay, refused (tampered) uploads, revocation, the hard access deadline, concurrent readers, a TA restart
and the recovery of a rotation that was in flight.

## Benchmarks

```bash
(cd utils && python generateRandomInput.py) # ../data/random_text_<timestamp> (1 GB); rename to random_text_1GB etc.
Benchmarking/init.sh 32 512 1024            # TA + 2 nodes + PerformanceTest.py per block size
(cd aont_based_encryption && python BlockSizeBenchmark.py 512)   # cipher only
(cd performance/system && python main.py)   # plots from Client/logs/<block size>/ (needs requirements-dev.txt)
```

`python tests/test_cipher.py` also prints a throughput measurement of the cipher.

`PerformanceTest.py` uploads, downloads and revokes one file per size and writes
`Client/logs/<block size>/performance_test_<size>.log`. Run every configuration several times and report
the median and spread. The numbers of the paper were measured with an earlier version of this code; re-measure
before citing them.

## Security notes

What this PoC enforces:

* No component acts on unauthenticated requests: clients sign every request, worker nodes require an
  enrolment token to register and TA-signed tokens to write, re-encrypt or serve a chunk.
* A read is authorized by the TA *and* by the node (signed token), and a token is bound to the user, the
  file, the operation and an expiry; it cannot be replayed after the access window closed.
* A write is committed only after the node confirmed that it holds exactly the ciphertext the TA authorized
  (hash and size). A refused or lost upload leaves the previous state intact.
* Revoking a user or closing the access window rotates the keys; this no longer depends on clients reporting
  that they are done. A chunk is not readable while it is being re-encrypted or rewritten.
* Every chunk has its own key material, with fresh randomness for every message; the AONT package key is
  random and is no longer a hard-coded constant.
* The TA state is encrypted at rest, and the TA recovers writes and re-encryptions that were in flight
  when it stopped.

What it does **not** provide (be explicit about this when describing the system):

* **The cipher is a construction, not a standardized primitive.** Its confidentiality relies on an
  all-or-nothing package transform followed by key-dependent permutations. It has not been independently
  analyzed, and this repository makes no claim about its security. Swapping the transform for a standard
  AEAD keeps the re-encryption workflow and is the recommended direction for anything beyond a PoC.
* **Re-encryption keys relate old and new keys.** As in the paper, the re-encryption key is derived from the
  old and the new permutation keys. A party that holds the old chunk key and obtains the corresponding
  re-encryption key can derive the new one: the node must not collude with a revoked user.
* **The TA is fully trusted and is a single point of failure** for availability. It knows every chunk key.
* **A malicious worker node can still corrupt or drop ciphertext.** Integrity is checked at upload and the
  padding is checked at decryption, but stored chunks are not protected by an authenticated data structure.
* **Metadata is visible to the TA and the nodes**: file names, sizes, chunk ids, which user accesses what.
* Tokens cannot be revoked before they expire (bounded by `tokenTtl` and the access window), and the built-in
  web servers are Flask's development servers, meant for a single process.
