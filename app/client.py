"""Console SecureChat client."""

from __future__ import annotations

import argparse
import json
import os
import socket
import threading
from contextlib import closing
from dataclasses import dataclass
from getpass import getpass
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from rich import print

from app.common import protocol
from app.common.utils import b64d, b64e, now_ms
from app.crypto import aes, dh, pki, sign
from app.storage import transcript

from cryptography.hazmat.primitives import hashes


def send_json(writer, payload: Dict[str, Any]) -> None:
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    writer.write(data + b"\n")
    writer.flush()


def recv_json(reader) -> Optional[Dict[str, Any]]:
    line = reader.readline()
    if not line:
        return None
    return json.loads(line.decode("utf-8"))


def send_secure(writer, key: bytes, payload: Dict[str, Any]) -> None:
    plaintext = json.dumps(payload).encode("utf-8")
    ciphertext = aes.encrypt_aes128_ecb(key, plaintext)
    writer.write(b64e(ciphertext).encode("ascii") + b"\n")
    writer.flush()


def recv_secure(reader, key: bytes) -> Optional[Dict[str, Any]]:
    line = reader.readline()
    if not line:
        return None
    ciphertext = b64d(line.decode("ascii").strip())
    plaintext = aes.decrypt_aes128_ecb(key, ciphertext)
    return json.loads(plaintext.decode("utf-8"))


def sig_material(seqno: int, ts: int, ct_b64: str) -> bytes:
    seq_bytes = seqno.to_bytes(8, "big")
    ts_bytes = ts.to_bytes(8, "big")
    return seq_bytes + ts_bytes + ct_b64.encode("ascii")


def perform_client_dh(reader, writer) -> bytes:
    params = dh.generate_parameters()
    kp = dh.generate_keypair(params)
    msg = protocol.DHClient(g=params.g, p=params.p, A=kp.public_value)
    send_json(writer, msg.dict())
    resp = recv_json(reader)
    if resp is None or resp.get("type") != "dh_server":
        raise RuntimeError("DH server response missing")
    shared = dh.derive_shared_secret(kp, resp["B"])
    return dh.kdf_trunc16_from_shared(shared)


@dataclass
class ClientSession:
    reader: Any
    writer: Any
    session_key: bytes
    server_cert: pki.CertBundle
    client_cert: pki.CertBundle
    client_priv
    transcript_file: transcript.Transcript

    def __post_init__(self):
        self.seq_out = 0
        self.last_server_seq = 0
        self.stop_event = threading.Event()
        self.seq_observed: List[int] = []
        self.server_fp = self.server_cert.cert.fingerprint(hashes.SHA256()).hex()
        self.client_fp = self.client_cert.cert.fingerprint(hashes.SHA256()).hex()
        self._receipt_sent = threading.Event()

    def log_message(self, seqno: int, ts: int, ct: str, sig: str, sender: str):
        fp = self.server_fp if sender == "server" else self.client_fp
        line = f"{seqno}|{ts}|{ct}|{sig}|{fp}"
        self.transcript_file.append_line(line)
        self.seq_observed.append(seqno)

    def send_text(self, text: str):
        self.seq_out += 1
        ts = now_ms()
        ct_bytes = aes.encrypt_aes128_ecb(self.session_key, text.encode("utf-8"))
        ct_b64 = b64e(ct_bytes)
        digest = sig_material(self.seq_out, ts, ct_b64)
        signature = sign.rsa_sign_sha256(self.client_priv, digest)
        msg = protocol.Msg(seqno=self.seq_out, ts=ts, ct=ct_b64, sig=b64e(signature))
        send_json(self.writer, msg.dict(by_alias=True))
        self.log_message(msg.seqno, msg.ts, msg.ct, msg.sig, sender="client")

    def recv_loop(self):
        try:
            while not self.stop_event.is_set():
                raw = recv_json(self.reader)
                if raw is None:
                    break
                msg_type = raw.get("type")
                if msg_type == "msg":
                    msg = protocol.Msg(**raw)
                    if msg.seqno <= self.last_server_seq:
                        print(f"[red]Replay detected (seq {msg.seqno})[/red]")
                        continue
                    self.last_server_seq = msg.seqno
                    digest = sig_material(msg.seqno, msg.ts, msg.ct)
                    valid = sign.rsa_verify_sha256(self.server_cert.public_key, b64d(msg.sig), digest)
                    if not valid:
                        print(f"[red]Signature invalid for seq {msg.seqno}[/red]")
                        continue
                    plaintext = aes.decrypt_aes128_ecb(self.session_key, b64d(msg.ct)).decode("utf-8")
                    print(f"[green]Server[{msg.seqno}]:[/green] {plaintext}")
                    self.log_message(msg.seqno, msg.ts, msg.ct, msg.sig, sender="server")
                elif msg_type == "receipt":
                    receipt = protocol.Receipt(**raw)
                    print(f"[magenta]Server receipt: {receipt.transcript_sha256}[/magenta]")
                    break
                else:
                    print(f"[yellow]Ignoring {msg_type}[/yellow]")
        finally:
            self.stop_event.set()
            self.send_receipt()

    def send_receipt(self):
        if self._receipt_sent.is_set():
            return
        lines = self.transcript_file.iter_lines()
        if not lines:
            return
        digest = transcript.transcript_hash(lines)
        signature = sign.rsa_sign_sha256(self.client_priv, digest.encode("ascii"))
        seqs = self.seq_observed or [0]
        receipt = protocol.Receipt(
            peer="client",
            first_seq=min(seqs),
            last_seq=max(seqs),
            transcript_sha256=digest,
            sig=b64e(signature),
        )
        send_json(self.writer, receipt.dict(by_alias=True))
        print(f"[bold]Client receipt sent: {digest}[/bold]")
        self._receipt_sent.set()


def collect_registration_inputs(args) -> protocol.Register:
    email = args.email or input("Email: ").strip()
    username = args.username or input("Username: ").strip()
    password = args.password or getpass("Password: ")
    return protocol.Register(email=email, username=username, pwd=password)


def collect_login_inputs(args) -> protocol.Login:
    email = args.email or input("Email: ").strip()
    username = args.username or input("Username: ").strip()
    password = args.password or getpass("Password: ")
    nonce = b64e(os.urandom(16))
    return protocol.Login(email=email, username=username, pwd=password, nonce=nonce)


def main():
    parser = argparse.ArgumentParser(description="SecureChat client")
    parser.add_argument("--register", action="store_true", help="Register a new user and exit")
    parser.add_argument("--email")
    parser.add_argument("--username")
    parser.add_argument("--password")
    args = parser.parse_args()

    load_dotenv()
    config = {
        "host": os.getenv("SERVER_HOST", "127.0.0.1"),
        "port": int(os.getenv("SERVER_PORT", "5000")),
        "ca_cert": os.getenv("CA_CERT_PATH", "certs/ca.cert.pem"),
        "client_cert": os.getenv("CLIENT_CERT_PATH", "certs/client.cert.pem"),
        "client_key": os.getenv("CLIENT_KEY_PATH", "certs/client.key.pem"),
        "expected_server_cn": os.getenv("EXPECTED_SERVER_CN"),
    }

    client_cert_pem = Path(config["client_cert"]).read_text(encoding="utf-8")
    client_cert_bundle = pki.load_cert(config["client_cert"])
    client_priv = sign.load_private_key_pem(config["client_key"])

    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.connect((config["host"], config["port"]))
        reader = sock.makefile("rb")
        writer = sock.makefile("wb")

        hello = protocol.Hello(**{"client cert": client_cert_pem, "nonce": b64e(os.urandom(16))})
        send_json(writer, hello.dict(by_alias=True))

        server_hello_raw = recv_json(reader)
        if server_hello_raw is None or server_hello_raw.get("type") != "server_hello":
            raise RuntimeError("Server hello missing")
        server_hello = protocol.ServerHello(**server_hello_raw)
        server_cert_bundle = pki.validate_peer_certificate(
            server_hello.server_cert.encode("utf-8"),
            ca_cert_path=config["ca_cert"],
            expected_hostname=config["expected_server_cn"],
        )

        ctrl_key = perform_client_dh(reader, writer)

        if args.register:
            reg = collect_registration_inputs(args)
            send_secure(writer, ctrl_key, reg.dict(by_alias=True))
            resp = recv_secure(reader, ctrl_key)
            if not resp:
                raise RuntimeError("No register response")
            control = protocol.ControlResponse(**resp)
            print(f"[bold]Register status: {control.status} ({control.detail})[/bold]")
            return

        login = collect_login_inputs(args)
        send_secure(writer, ctrl_key, login.dict(by_alias=True))
        resp = recv_secure(reader, ctrl_key)
        if not resp:
            raise RuntimeError("No login response")
        control = protocol.ControlResponse(**resp)
        if control.status != "ok":
            raise RuntimeError(f"Login failed: {control.detail}")

        session_start = recv_secure(reader, ctrl_key)
        if not session_start or session_start.get("type") != "session_start":
            raise RuntimeError("Session start missing")

        session_key = perform_client_dh(reader, writer)

        transcript_name = f"{login.username}_{now_ms()}"
        transcript_file = transcript.open_transcript(transcript_name)
        session = ClientSession(
            reader=reader,
            writer=writer,
            session_key=session_key,
            server_cert=server_cert_bundle,
            client_cert=client_cert_bundle,
            client_priv=client_priv,
            transcript_file=transcript_file,
        )

        recv_thread = threading.Thread(target=session.recv_loop, daemon=True)
        recv_thread.start()
        print("[bold green]Secure chat started. Type /quit to exit.[/bold green]")

        try:
            while not session.stop_event.is_set():
                text = input("> ").strip()
                if not text:
                    continue
                if text.lower() == "/quit":
                    break
                session.send_text(text)
        except KeyboardInterrupt:
            print("\n[red]Interrupted[/red]")
        finally:
            session.stop_event.set()
            session.send_receipt()
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
            recv_thread.join(timeout=1)


if __name__ == "__main__":
    main()
