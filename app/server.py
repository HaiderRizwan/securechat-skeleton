"""Console-based SecureChat server (application-layer crypto)."""

from __future__ import annotations

import json
import os
import secrets
import socket
import threading
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from rich import print
from rich.console import Console

from app.common import protocol
from app.common.utils import b64d, b64e, now_ms
from app.crypto import aes, dh, pki, sign
from app.storage import db, transcript

from cryptography.hazmat.primitives import hashes


console = Console()


def load_pem(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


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


def derive_ctrl_key(dh_client_msg: protocol.DHClient, reader, writer):
    params = dh.DHParams(p=dh_client_msg.p, g=dh_client_msg.g)
    server_kp = dh.generate_keypair(params)
    shared = dh.derive_shared_secret(server_kp, dh_client_msg.A)
    key = dh.kdf_trunc16_from_shared(shared)
    dh_server_msg = protocol.DHServer(B=server_kp.public_value)
    send_json(writer, dh_server_msg.dict())
    return key


class SessionContext:
    def __init__(
        self,
        conn: socket.socket,
        reader,
        writer,
        client_cert: pki.CertBundle,
        server_cert: pki.CertBundle,
        server_priv,
        session_key: bytes,
        transcript_file: transcript.Transcript,
    ):
        self.conn = conn
        self.reader = reader
        self.writer = writer
        self.client_cert = client_cert
        self.server_cert = server_cert
        self.server_priv = server_priv
        self.session_key = session_key
        self.transcript_file = transcript_file
        self.seq_out = 0
        self.last_client_seq = 0
        self.seq_observed: List[int] = []

        self.client_fp = client_cert.cert.fingerprint(hashes.SHA256()).hex()
        self.server_fp = server_cert.cert.fingerprint(hashes.SHA256()).hex()

    def log_message(self, seqno: int, ts: int, ct: str, sig: str, sender: str) -> None:
        fp = self.client_fp if sender == "client" else self.server_fp
        line = f"{seqno}|{ts}|{ct}|{sig}|{fp}"
        self.transcript_file.append_line(line)
        self.seq_observed.append(seqno)

    def send_text(self, text: str) -> None:
        self.seq_out += 1
        ts = now_ms()
        ct_bytes = aes.encrypt_aes128_ecb(self.session_key, text.encode("utf-8"))
        ct_b64 = b64e(ct_bytes)
        digest = sig_material(self.seq_out, ts, ct_b64)
        signature = sign.rsa_sign_sha256(self.server_priv, digest)
        msg = protocol.Msg(seqno=self.seq_out, ts=ts, ct=ct_b64, sig=b64e(signature))
        send_json(self.writer, msg.dict(by_alias=True))
        self.log_message(msg.seqno, msg.ts, msg.ct, msg.sig, sender="server")


def handle_session_messages(ctx: SessionContext):
    console.log("[bold green]Session started[/bold green]")
    try:
        while True:
            raw = recv_json(ctx.reader)
            if raw is None:
                break
            msg_type = raw.get("type")
            if msg_type == "msg":
                msg = protocol.Msg(**raw)
                if msg.seqno <= ctx.last_client_seq:
                    console.log(f"[red]Replay detected (seq {msg.seqno})[/red]")
                    continue
                ctx.last_client_seq = msg.seqno

                digest = sig_material(msg.seqno, msg.ts, msg.ct)
                valid = sign.rsa_verify_sha256(ctx.client_cert.public_key, b64d(msg.sig), digest)
                if not valid:
                    console.log(f"[red]Signature verification failed for seq {msg.seqno}[/red]")
                    continue

                pt = aes.decrypt_aes128_ecb(ctx.session_key, b64d(msg.ct)).decode("utf-8")
                console.print(f"[cyan]Client[{msg.seqno}]:[/cyan] {pt}")
                ctx.log_message(msg.seqno, msg.ts, msg.ct, msg.sig, sender="client")

                # Auto echo response
                ctx.send_text(f"Server echo ({msg.seqno}): {pt}")
            elif msg_type == "receipt":
                receipt = protocol.Receipt(**raw)
                console.print(f"[magenta]Received client receipt: {receipt.transcript_sha256}[/magenta]")
                break
            else:
                console.log(f"[yellow]Ignoring unexpected message: {msg_type}[/yellow]")
    finally:
        send_session_receipt(ctx)


def send_session_receipt(ctx: SessionContext):
    lines = ctx.transcript_file.iter_lines()
    if not lines:
        return
    digest = transcript.transcript_hash(lines)
    signature = sign.rsa_sign_sha256(ctx.server_priv, digest.encode("ascii"))
    seqs = ctx.seq_observed or [0]
    receipt = protocol.Receipt(
        peer="server",
        first_seq=min(seqs),
        last_seq=max(seqs),
        transcript_sha256=digest,
        sig=b64e(signature),
    )
    send_json(ctx.writer, receipt.dict(by_alias=True))
    console.print(f"[bold]Session receipt sent: {digest}[/bold]")


def handle_client(conn: socket.socket, addr, config):
    console.print(f"[blue]Incoming connection from {addr}[/blue]")
    with conn:
        reader = conn.makefile("rb")
        writer = conn.makefile("wb")
        try:
            hello_raw = recv_json(reader)
            if hello_raw is None or hello_raw.get("type") != "hello":
                console.print("[red]Missing hello[/red]")
                return
            hello = protocol.Hello(**hello_raw)

            client_cert = pki.validate_peer_certificate(
                hello.client_cert.encode("utf-8"),
                ca_cert_path=config["ca_cert"],
                expected_hostname=config.get("expected_client_cn"),
            )

            server_nonce = secrets.token_bytes(16)
            server_hello = protocol.ServerHello(
                **{
                    "server cert": config["server_cert_pem"],
                    "nonce": b64e(server_nonce),
                }
            )
            send_json(writer, server_hello.dict(by_alias=True))

            # Control-plane DH
            dh_client_raw = recv_json(reader)
            if dh_client_raw is None or dh_client_raw.get("type") != "dh_client":
                console.print("[red]Missing DH client params[/red]")
                return
            ctrl_key = derive_ctrl_key(protocol.DHClient(**dh_client_raw), reader, writer)

            control_msg = recv_secure(reader, ctrl_key)
            if control_msg is None:
                console.print("[red]No control message[/red]")
                return

            msg_type = control_msg.get("type")
            if msg_type == "register":
                handle_register(control_msg, writer, ctrl_key)
                return
            if msg_type != "login":
                send_secure(writer, ctrl_key, protocol.ControlResponse(status="error", detail="unknown control type").dict())
                return

            login_ok, username = handle_login(control_msg)
            if not login_ok:
                send_secure(
                    writer,
                    ctrl_key,
                    protocol.ControlResponse(status="error", detail="bad credentials").dict(),
                )
                return

            send_secure(writer, ctrl_key, protocol.ControlResponse(status="ok").dict())
            send_secure(writer, ctrl_key, protocol.SessionStart().dict())

            # Second DH for session key
            dh_client_raw2 = recv_json(reader)
            if dh_client_raw2 is None or dh_client_raw2.get("type") != "dh_client":
                console.print("[red]Missing session DH[/red]")
                return
            session_key = derive_ctrl_key(protocol.DHClient(**dh_client_raw2), reader, writer)

            transcript_name = f"{username}_{now_ms()}"
            transcript_file = transcript.open_transcript(transcript_name)

            ctx = SessionContext(
                conn=conn,
                reader=reader,
                writer=writer,
                client_cert=client_cert,
                server_cert=config["server_cert_bundle"],
                server_priv=config["server_priv"],
                session_key=session_key,
                transcript_file=transcript_file,
            )
            handle_session_messages(ctx)
        except Exception as exc:  # pragma: no cover - best effort logging
            console.print(f"[red]Session error: {exc}[/red]")


def handle_register(msg: Dict[str, Any], writer, key: bytes):
    register = protocol.Register(**msg)
    salt = secrets.token_bytes(16)
    try:
        db.store_user(register.email, register.username, salt, register.pwd)
        send_secure(
            writer,
            key,
            protocol.ControlResponse(status="ok", detail="registered").dict(),
        )
        console.print(f"[green]Registered {register.username}[/green]")
    except Exception as exc:
        send_secure(
            writer,
            key,
            protocol.ControlResponse(status="error", detail=str(exc)).dict(),
        )


def handle_login(msg: Dict[str, Any]) -> tuple[bool, str]:
    login = protocol.Login(**msg)
    ok = db.verify_password(login.username, login.pwd)
    if ok:
        console.print(f"[green]Login success: {login.username}[/green]")
        return True, login.username
    console.print(f"[red]Login failed for {login.username}[/red]")
    return False, login.username


def main():
    load_dotenv()
    config = {
        "host": os.getenv("SERVER_HOST", "127.0.0.1"),
        "port": int(os.getenv("SERVER_PORT", "5000")),
        "ca_cert": os.getenv("CA_CERT_PATH", "certs/ca.cert.pem"),
        "server_cert": os.getenv("SERVER_CERT_PATH", "certs/server.cert.pem"),
        "server_key": os.getenv("SERVER_KEY_PATH", "certs/server.key.pem"),
        "expected_client_cn": os.getenv("EXPECTED_CLIENT_CN"),
    }

    config["server_cert_pem"] = load_pem(config["server_cert"])
    config["server_cert_bundle"] = pki.load_cert(config["server_cert"])
    config["server_priv"] = sign.load_private_key_pem(config["server_key"])

    db.init_schema()

    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((config["host"], config["port"]))
        sock.listen()
        console.print(f"[bold]SecureChat server listening on {config['host']}:{config['port']}[/bold]")
        while True:
            conn, addr = sock.accept()
            thread = threading.Thread(target=handle_client, args=(conn, addr, config), daemon=True)
            thread.start()


if __name__ == "__main__":
    main()
