"""FastAPI application for CipherLink: PKI/CA, Zero-Knowledge Relay, Custom RSA Engine & Attack Lab."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import secrets
import time
from typing import Any, Dict, List, Literal, Optional
import uuid

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.attack_lab.benchmark import run_crypto_benchmark
from app.attack_lab.protocol_attacks import (
    simulate_mitm_attack,
    simulate_replay_attack,
    simulate_tamper_attack,
)
from app.attack_lab.rsa_crack import crack_rsa_key
from app.attack_lab.security_audit import run_full_security_audit
from app.crypto_core.hybrid import hybrid_decrypt, hybrid_encrypt
from app.crypto_core.rsa import (
    PaddingMode,
    RSAPrivateKey,
    RSAPublicKey,
    decrypt_bytes,
    encrypt_bytes,
    generate_keypair,
)
from app.crypto_core.signature import sha256_hex, sign_bytes, verify_bytes
from app.pki_ca.ca_service import CertificateAuthority
from app.pki_ca.models import CertificateSigningRequest, DigitalCertificate, SubjectInfo
from app.relay_ws.manager import RelayManager
from app.relay_ws.replay_guard import ReplayGuard

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
CA_STORE_PATH = DATA_DIR / "ca_state.json"

app = FastAPI(
    title="CipherLink E2EE API",
    description="End-to-End Encrypted Communication System with Self-Implemented RSA, PKI/CA, and Cryptanalysis Lab.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ca_service = CertificateAuthority(ca_key_bits=1024, store_path=CA_STORE_PATH)
relay_manager = RelayManager()
replay_guard = ReplayGuard(max_skew_seconds=300)


# ---------------------------------------------------------------------------
# Pydantic Request Schemas
# ---------------------------------------------------------------------------


class KeygenRequest(BaseModel):
    key_bits: int = Field(default=1024, ge=32, le=2048)


class IssueCertRequest(BaseModel):
    subject_id: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=64)
    role: Literal["user", "service"] = "user"
    public_key: Dict[str, Any]
    validity_days: int = Field(default=365, ge=1, le=3650)


class VerifyCertRequest(BaseModel):
    certificate: Dict[str, Any]
    expected_subject_id: Optional[str] = None


class RevokeCertRequest(BaseModel):
    serial_number: str
    reason: str = "key_compromise"


class SealPacketRequest(BaseModel):
    sender_id: str
    receiver_id: str
    sender_cert_serial: str
    plaintext: str
    sender_private_key: Dict[str, Any]
    receiver_certificate: Dict[str, Any]
    crypto_mode: Literal["RSA_CHUNKED", "HYBRID_RSA_AES"] = "RSA_CHUNKED"
    padding: PaddingMode = "PKCS1_V1_5"
    verify_receiver_cert: bool = True


class OpenPacketRequest(BaseModel):
    packet: Dict[str, Any]
    receiver_private_key: Dict[str, Any]
    sender_certificate: Dict[str, Any]
    verify_sender_cert: bool = True
    enforce_replay_guard: bool = True


class RelayPacketRequest(BaseModel):
    packet: Dict[str, Any]


class RSACrackRequest(BaseModel):
    key_bits: int = Field(default=48, ge=32, le=2048)
    method: Literal["pollard_rho", "fermat"] = "pollard_rho"
    timeout_sec: float = Field(default=2.0, ge=0.1, le=10.0)
    sample_plaintext: str = "CipherLink secret message intercepted on wire!"
    public_key: Optional[Dict[str, Any]] = None
    ciphertext_chunks: Optional[List[str]] = None
    padding: PaddingMode = "NONE"


class MitmAttackRequest(BaseModel):
    enable_ca_verification: bool = True
    message: str = "TOP_SECRET_TRANSFER: approve_budget=50000"
    key_bits: int = Field(default=512, ge=128, le=1024)


class TamperAttackRequest(BaseModel):
    message: str = "Approve deployment to production cluster #3."
    key_bits: int = Field(default=512, ge=128, le=1024)


class ReplayAttackRequest(BaseModel):
    enable_replay_guard: bool = True
    message: str = "TRANSFER_ORDER: send_wire_transfer(amount=10000)"
    key_bits: int = Field(default=512, ge=128, le=1024)


class BenchmarkRequest(BaseModel):
    key_bits_list: List[int] = Field(default=[512, 1024])
    payload_bytes: int = Field(default=1024, ge=128, le=16384)


class SecurityAuditRequest(BaseModel):
    target_key_bits: int = Field(default=48, ge=32, le=2048)
    ca_enabled: bool = False
    replay_guard_enabled: bool = False


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "issuer": ca_service.issuer_name,
        "online_nodes": relay_manager.online_nodes(),
        "issued_certificates": len(ca_service.list_certificates()),
        "revoked_certificates": len(ca_service.list_crl()),
    }


# ---------------------------------------------------------------------------
# PKI / CA Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/ca/info")
def get_ca_info() -> Dict[str, Any]:
    return {
        "issuer_name": ca_service.issuer_name,
        "public_key": ca_service.public_key.to_dict(),
        "fingerprint": sha256_hex(json.dumps(ca_service.public_key.to_dict(), sort_keys=True).encode("utf-8"))[:32],
        "issued_count": len(ca_service.list_certificates()),
        "revoked_count": len(ca_service.list_crl()),
    }


@app.get("/api/ca/certificates")
def list_certificates() -> List[Dict[str, Any]]:
    certs = ca_service.list_certificates()
    return [
        {
            **c.to_dict(),
            "revoked": ca_service.is_revoked(c.serial_number),
        }
        for c in certs
    ]


@app.get("/api/ca/crl")
def list_crl() -> List[Dict[str, Any]]:
    return [asdict(r) for r in ca_service.list_crl()]


@app.post("/api/ca/issue")
def issue_certificate(req: IssueCertRequest) -> Dict[str, Any]:
    try:
        pub = RSAPublicKey.from_dict(req.public_key)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid RSA public key: {exc}") from exc

    cert = ca_service.issue_certificate(
        CertificateSigningRequest(
            subject=SubjectInfo(id=req.subject_id, display_name=req.display_name, role=req.role),
            public_key=pub,
            validity_days=req.validity_days,
        )
    )
    return {**cert.to_dict(), "revoked": False}


@app.post("/api/ca/verify")
def verify_certificate(req: VerifyCertRequest) -> Dict[str, Any]:
    try:
        cert = DigitalCertificate.from_dict(req.certificate)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid certificate payload: {exc}") from exc
    res = ca_service.verify_certificate(cert, expected_subject_id=req.expected_subject_id)
    return asdict(res)


@app.post("/api/ca/revoke")
def revoke_certificate(req: RevokeCertRequest) -> Dict[str, Any]:
    try:
        record = ca_service.revoke_certificate(req.serial_number, reason=req.reason)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return asdict(record)


# ---------------------------------------------------------------------------
# Stateless Client-Side Crypto Helper Endpoints (Private Keys Never Stored)
# ---------------------------------------------------------------------------


@app.post("/api/crypto/keygen")
def crypto_keygen(req: KeygenRequest) -> Dict[str, Any]:
    t0 = time.perf_counter()
    pub, priv = generate_keypair(key_bits=req.key_bits)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "public_key": pub.to_dict(),
        "private_key": priv.to_dict(),
        "keygen_ms": elapsed_ms,
    }


@app.post("/api/crypto/seal")
def crypto_seal(req: SealPacketRequest) -> Dict[str, Any]:
    """Sign and encrypt a message locally on behalf of the client; server never persists private keys."""
    try:
        sender_priv = RSAPrivateKey.from_dict(req.sender_private_key)
        receiver_cert = DigitalCertificate.from_dict(req.receiver_certificate)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid key or certificate: {exc}") from exc

    cert_check = ca_service.verify_certificate(receiver_cert, expected_subject_id=req.receiver_id)
    if req.verify_receiver_cert and not cert_check.valid:
        raise HTTPException(status_code=400, detail=f"Receiver certificate rejected: {cert_check.reason}")

    receiver_pub = receiver_cert.extract_public_key()
    effective_padding: PaddingMode = req.padding
    if receiver_pub.key_bits < 96 and effective_padding == "PKCS1_V1_5":
        effective_padding = "NONE"

    timestamp = int(time.time())
    nonce = secrets.token_hex(16)
    envelope = {
        "text": req.plaintext,
        "timestamp": timestamp,
        "nonce": nonce,
        "sender_id": req.sender_id,
        "receiver_id": req.receiver_id,
    }
    raw_envelope = json.dumps(envelope, sort_keys=True, ensure_ascii=False).encode("utf-8")
    digest_hex = sha256_hex(raw_envelope)

    t_sign = time.perf_counter()
    signature_hex = sign_bytes(raw_envelope, sender_priv)
    sign_ms = round((time.perf_counter() - t_sign) * 1000.0, 2)

    t_enc = time.perf_counter()
    ciphertext_chunks: List[str] = []
    hybrid_bundle: Optional[Dict[str, Any]] = None
    try:
        if req.crypto_mode == "HYBRID_RSA_AES":
            hybrid_bundle = hybrid_encrypt(raw_envelope, receiver_pub, padding=effective_padding)
            ciphertext_chunks = hybrid_bundle["encrypted_key_chunks"]
        else:
            ciphertext_chunks = encrypt_bytes(raw_envelope, receiver_pub, padding=effective_padding)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Encryption failed: {exc}") from exc
    encrypt_ms = round((time.perf_counter() - t_enc) * 1000.0, 2)

    packet: Dict[str, Any] = {
        "msg_id": str(uuid.uuid4()),
        "sender_id": req.sender_id,
        "receiver_id": req.receiver_id,
        "sender_cert_serial": req.sender_cert_serial,
        "receiver_cert_serial": receiver_cert.serial_number,
        "crypto_mode": req.crypto_mode,
        "key_bits": receiver_pub.key_bits,
        "padding": effective_padding,
        "timestamp": timestamp,
        "nonce": nonce,
        "plaintext_bytes": len(req.plaintext.encode("utf-8")),
        "plaintext_bits": len(req.plaintext.encode("utf-8")) * 8,
        "payload_sha256": digest_hex,
        "ciphertext_chunks": ciphertext_chunks,
        "hybrid_bundle": hybrid_bundle,
        "signature": signature_hex,
    }
    return {
        "packet": packet,
        "metrics": {
            "sign_ms": sign_ms,
            "encrypt_ms": encrypt_ms,
            "chunk_count": len(ciphertext_chunks),
            "plaintext_bits": packet["plaintext_bits"],
            "receiver_cert_check": asdict(cert_check),
        },
    }


@app.post("/api/crypto/open")
def crypto_open(req: OpenPacketRequest) -> Dict[str, Any]:
    """Verify sender certificate, decrypt packet, check SHA-256 signature & anti-replay."""
    packet = req.packet
    try:
        receiver_priv = RSAPrivateKey.from_dict(req.receiver_private_key)
        sender_cert = DigitalCertificate.from_dict(req.sender_certificate)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid key or certificate: {exc}") from exc

    cert_check = ca_service.verify_certificate(sender_cert, expected_subject_id=packet.get("sender_id"))
    if req.verify_sender_cert and not cert_check.valid:
        return {
            "ok": False,
            "error": f"Sender certificate rejected: {cert_check.reason}",
            "cert_check": asdict(cert_check),
            "signature_ok": False,
            "replay_ok": False,
        }

    padding: PaddingMode = packet.get("padding", "PKCS1_V1_5")
    crypto_mode = packet.get("crypto_mode", "RSA_CHUNKED")

    t_dec = time.perf_counter()
    try:
        if crypto_mode == "HYBRID_RSA_AES":
            raw_envelope = hybrid_decrypt(packet["hybrid_bundle"], receiver_priv, padding=padding)
        else:
            raw_envelope = decrypt_bytes(packet["ciphertext_chunks"], receiver_priv, padding=padding, use_crt=True)
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Decryption/padding integrity failed (possible ciphertext tampering): {exc}",
            "cert_check": asdict(cert_check),
            "signature_ok": False,
            "replay_ok": False,
        }
    decrypt_ms = round((time.perf_counter() - t_dec) * 1000.0, 2)

    t_ver = time.perf_counter()
    sender_pub = sender_cert.extract_public_key()
    sig_ok = verify_bytes(raw_envelope, packet.get("signature", ""), sender_pub)
    verify_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)

    if not sig_ok:
        return {
            "ok": False,
            "error": "SHA-256 + RSA digital signature verification FAILED (tampered or forged sender).",
            "cert_check": asdict(cert_check),
            "signature_ok": False,
            "replay_ok": False,
            "decrypt_ms": decrypt_ms,
            "verify_ms": verify_ms,
        }

    try:
        envelope = json.loads(raw_envelope.decode("utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Invalid decrypted JSON envelope: {exc}",
            "cert_check": asdict(cert_check),
            "signature_ok": True,
            "replay_ok": False,
        }

    replay_ok, replay_reason = replay_guard.check_and_record(
        nonce=str(envelope.get("nonce", "")),
        timestamp=int(envelope.get("timestamp", 0)),
        enabled=req.enforce_replay_guard,
    )
    if not replay_ok:
        return {
            "ok": False,
            "error": f"Replay attack blocked: {replay_reason}",
            "cert_check": asdict(cert_check),
            "signature_ok": True,
            "replay_ok": False,
            "replay_reason": replay_reason,
            "decrypt_ms": decrypt_ms,
            "verify_ms": verify_ms,
        }

    return {
        "ok": True,
        "plaintext": envelope["text"],
        "envelope": envelope,
        "cert_check": asdict(cert_check),
        "signature_ok": True,
        "replay_ok": True,
        "replay_reason": replay_reason,
        "decrypt_ms": decrypt_ms,
        "verify_ms": verify_ms,
    }


# ---------------------------------------------------------------------------
# Zero-Knowledge Relay & WebSocket Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/relay/send")
async def relay_send(req: RelayPacketRequest) -> Dict[str, Any]:
    await relay_manager.relay_packet(req.packet)
    return {"relayed": True, "msg_id": req.packet.get("msg_id")}


@app.get("/api/relay/packets")
def relay_list_packets() -> List[Dict[str, Any]]:
    return relay_manager.list_packets()


@app.delete("/api/relay/packets")
def relay_clear_packets() -> Dict[str, Any]:
    relay_manager.clear_packets()
    replay_guard.reset()
    return {"cleared": True}


@app.websocket("/ws/{node_id}")
async def websocket_relay(websocket: WebSocket, node_id: str) -> None:
    await relay_manager.connect(node_id, websocket)
    try:
        await websocket.send_json({"type": "connected", "node_id": node_id, "online_nodes": relay_manager.online_nodes()})
        while True:
            data = await websocket.receive_json()
            if data.get("type") == "ciphertext_packet" and isinstance(data.get("packet"), dict):
                await relay_manager.relay_packet(data["packet"])
            elif data.get("type") == "ping":
                await websocket.send_json({"type": "pong", "ts": int(time.time())})
    except WebSocketDisconnect:
        relay_manager.disconnect(node_id, websocket)


# ---------------------------------------------------------------------------
# Red-Team Attack Lab & Benchmark Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/attacks/rsa-crack")
def attack_rsa_crack(req: RSACrackRequest) -> Dict[str, Any]:
    if req.public_key is not None:
        pub = RSAPublicKey.from_dict(req.public_key)
        chunks = req.ciphertext_chunks
        pad = req.padding
    else:
        pub, _ = generate_keypair(key_bits=req.key_bits)
        pad = "NONE" if req.key_bits < 96 else "PKCS1_V1_5"
        chunks = encrypt_bytes(req.sample_plaintext.encode("utf-8"), pub, padding=pad)

    res = crack_rsa_key(
        pub=pub,
        ciphertext_chunks=chunks,
        padding=pad,
        method=req.method,
        timeout_sec=req.timeout_sec,
    )
    return asdict(res)


@app.post("/api/attacks/mitm")
def attack_mitm(req: MitmAttackRequest) -> Dict[str, Any]:
    res = simulate_mitm_attack(
        ca=ca_service,
        enable_ca_verification=req.enable_ca_verification,
        message=req.message,
        key_bits=req.key_bits,
    )
    return asdict(res)


@app.post("/api/attacks/tamper")
def attack_tamper(req: TamperAttackRequest) -> Dict[str, Any]:
    res = simulate_tamper_attack(message=req.message, key_bits=req.key_bits)
    return asdict(res)


@app.post("/api/attacks/replay")
def attack_replay(req: ReplayAttackRequest) -> Dict[str, Any]:
    res = simulate_replay_attack(
        enable_replay_guard=req.enable_replay_guard,
        message=req.message,
        key_bits=req.key_bits,
    )
    return asdict(res)


@app.post("/api/attacks/benchmark")
def attack_benchmark(req: BenchmarkRequest) -> Dict[str, Any]:
    rows = run_crypto_benchmark(key_bits_list=req.key_bits_list, payload_bytes=req.payload_bytes)
    return {"results": rows}


@app.post("/api/attacks/audit")
def attack_security_audit(req: SecurityAuditRequest) -> Dict[str, Any]:
    return run_full_security_audit(
        ca=ca_service,
        target_key_bits=req.target_key_bits,
        ca_enabled=req.ca_enabled,
        replay_guard_enabled=req.replay_guard_enabled,
    )
