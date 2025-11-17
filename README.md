
# SecureChat – Assignment #2 (CS-3002 Information Security, Fall 2025)

Fully implemented console Secure Chat system that satisfies the assignment’s CIANR requirements entirely at the application layer. TLS/SSL is never used; every primitive (PKI, DH, AES, RSA, SHA-256) is orchestrated manually according to the protocol in the specification.

## ✨ Feature Highlights

- **PKI toolchain** (`scripts/gen_ca.py`, `scripts/gen_cert.py`) to build a self-signed root CA and issue leaf certificates for the server and client.
- **Mutual certificate validation** before any sensitive data is exchanged (signature chain, validity window, hostname/CN).
- **Two-stage DH key agreement**:
  - Stage 1 derives a temporary AES-128 key that protects registration/login messages.
  - Stage 2 (post-auth) derives the chat session key.
- **MySQL-backed credential store** with per-user 16-byte salts and `hex(sha256(salt||password))`.
- **Encrypted + signed chat plane**: AES-128 (ECB+PKCS#7) for confidentiality, RSA PKCS#1 v1.5 + SHA-256 signatures over `seqno||ts||ct`, strict replay protection, and automatic server echo replies.
- **Non-repudiation artifacts**: append-only transcripts plus signed session receipts (`protocol.Receipt`) from both peers.

## 🗂️ Repository Map

```
app/
  client.py             # Interactive console client
  server.py             # Multi-threaded server
  common/
    protocol.py         # Pydantic message models
    utils.py            # Base64/time/hash helpers
  crypto/
    aes.py / dh.py / pki.py / sign.py
  storage/
    db.py               # MySQL persistence
    transcript.py       # Transcript + hash helpers
scripts/
  gen_ca.py             # Root CA generator
  gen_cert.py           # Leaf certificate issuance
tests/manual/NOTES.md    # Manual Wireshark/test checklist
requirements.txt         # Dependencies (cryptography, PyMySQL, rich, …)
```

> **Note:** Add a local `.env` (see template below) plus the generated `certs/*.pem` and never commit those secrets.

### Repository link

- GitHub fork used for this assignment: `https://github.com/HaiderRizwan/securechat-skeleton`

### `.env` template (create manually)

```
SERVER_HOST=127.0.0.1
SERVER_PORT=5000

DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=scuser
DB_PASSWORD=scpass
DB_NAME=securechat

CA_CERT_PATH=certs/ca.cert.pem
SERVER_CERT_PATH=certs/server.cert.pem
SERVER_KEY_PATH=certs/server.key.pem
CLIENT_CERT_PATH=certs/client.cert.pem
CLIENT_KEY_PATH=certs/client.key.pem

EXPECTED_SERVER_CN=server.local
EXPECTED_CLIENT_CN=client.local
TRANSCRIPTS_DIR=transcripts
```

## 🚀 Quick Start

1. **Install dependencies**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Provision MySQL (Docker example)**
   ```bash
   docker run -d --name securechat-db \
     -e MYSQL_ROOT_PASSWORD=rootpass \
     -e MYSQL_DATABASE=securechat \
     -e MYSQL_USER=scuser \
     -e MYSQL_PASSWORD=scpass \
     -p 3306:3306 mysql:8
   python -m app.storage.db --init
   ```

3. **Generate PKI assets**
   ```bash
   python scripts/gen_ca.py --name "FAST-NU Root CA"
   python scripts/gen_cert.py --cn server.local --out certs/server
   python scripts/gen_cert.py --cn client.local --out certs/client
   ```

4. **Start the server**
   ```bash
   python -m app.server
   ```

5. **Register a user (one-time)**
   ```bash
   python -m app.client --register --email alice@example.com --username alice
   # password prompt appears securely (getpass)
   ```

6. **Login + chat**
   ```bash
   python -m app.client --email alice@example.com --username alice
   # type messages, /quit to exit
   ```

Server automatically replies with signed echo messages so each direction exercises the integrity and non-repudiation machinery. Both peers emit receipts once a session terminates; transcript logs are placed under `transcripts/`.

## 🔐 Protocol Walkthrough

1. **Control Plane**
   - JSON `hello` / `server_hello` exchange with PEM certificates + nonces.
   - Certificates validated via CA chain + expiry + CN.
   - First DH (client initiated) → AES-128 key securing register/login payloads (sent as base64(AES(JSON)) on the wire).
   - Server stores salts/hashes in MySQL; logins require valid cert *and* password.

2. **Session Key Agreement**
   - After successful login the server sends encrypted `session_start`.
   - Client triggers a second DH exchange; the derived key protects all chat traffic.

3. **Data Plane**
   - Every message carries `{type,msg,seqno,ts,ct,sig}`.
   - `ct` is AES-128(ECB+PKCS#7) ciphertext; `sig` is RSA over SHA-256 of `seqno||ts||ct`.
   - Replay defense via monotonically increasing `seqno`.

4. **Non-Repudiation**
   - Each direction appends `seqno|ts|ct|sig|peer-fingerprint` to its transcript.
   - `transcript.TranscriptHash` = SHA-256 over concatenated lines.
   - Receipts (`protocol.Receipt`) sign the hash and range of observed sequence numbers.

## 🧪 Testing Checklist

- **Wireshark**: capture TCP session → only ciphertext visible; share filters.
- **Invalid cert**: swap in unsigned PEM → server/client raises `BAD_CERT`.
- **Tamper**: flip a byte in `ct` or `sig` while replaying with `socat` → recipient logs `Signature invalid`.
- **Replay**: resend a previous `msg` JSON → triggers `Replay detected`.
- **Receipts**: verify offline with `openssl dgst -sha256` + `openssl rsautl -verify`.

Document those artefacts in `tests/manual/NOTES.md`, attach PCAPs, and cite commands in the final report.

## 📦 Submission Tips

- Keep certs, private keys, and `.env` **out of git**; only provide generation scripts plus reproducible instructions.
- Ensure ≥10 meaningful commits narrating CA creation, crypto helpers, DB layer, server, client, and testing.
- Export a MySQL schema dump + sanitized sample records to accompany the GCR submission.  
  - This repo includes `mysql_dump.sql` with the `users` table schema and a dummy user row, matching `app/storage/db.py`.

Happy hacking! 🎯
