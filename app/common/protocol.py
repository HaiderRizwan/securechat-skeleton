"""Pydantic models for the application‑layer protocol messages.

Each message is serialised to/from JSON on the wire.  The ``type`` field
is used as a simple discriminator.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class Hello(BaseModel):
    type: Literal["hello"] = "hello"
    client_cert: str = Field(alias="client cert")
    nonce: str  # base64


class ServerHello(BaseModel):
    type: Literal["server_hello"] = "server_hello"
    server_cert: str = Field(alias="server cert")
    nonce: str  # base64


class Register(BaseModel):
    type: Literal["register"] = "register"
    email: str
    username: str
    pwd: str  # plaintext password (channel already AES-encrypted)
    salt: Optional[str] = None  # reserved (unused) for compatibility


class Login(BaseModel):
    type: Literal["login"] = "login"
    email: str
    username: str
    pwd: str  # plaintext password (protected by AES control channel)
    nonce: str


class DHClient(BaseModel):
    type: Literal["dh_client"] = "dh_client"
    g: int
    p: int
    A: int


class DHServer(BaseModel):
    type: Literal["dh_server"] = "dh_server"
    B: int


class Msg(BaseModel):
    type: Literal["msg"] = "msg"
    seqno: int
    ts: int = Field(alias="ts")
    ct: str  # base64 ciphertext
    sig: str  # base64 signature over SHA256(seqno||ts||ct)


class Receipt(BaseModel):
    type: Literal["receipt"] = "receipt"
    peer: Literal["client", "server"]
    first_seq: int = Field(alias="first seq")
    last_seq: int = Field(alias="last seq")
    transcript_sha256: str = Field(alias="transcript sha256")
    sig: str  # base64 signature over transcript_sha256


class ControlResponse(BaseModel):
    type: Literal["control_resp"] = "control_resp"
    status: Literal["ok", "error"]
    detail: Optional[str] = None


class SessionStart(BaseModel):
    type: Literal["session_start"] = "session_start"


ProtocolMessage = (
    Hello
    | ServerHello
    | Register
    | Login
    | DHClient
    | DHServer
    | Msg
    | Receipt
    | ControlResponse
    | SessionStart
)

