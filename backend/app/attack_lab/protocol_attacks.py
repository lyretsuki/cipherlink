"""Protocol-level attack simulations: MITM, ciphertext tampering, and replay attacks."""

from __future__ import annotations

from dataclasses import dataclass
import json
import secrets
import time
from typing import Any, Dict, Set

from app.crypto_core.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    decrypt_bytes,
    encrypt_bytes,
    generate_keypair,
)
from app.crypto_core.signature import sign_bytes, verify_bytes
from app.pki_ca.ca_service import CertificateAuthority
from app.pki_ca.models import CertificateSigningRequest, DigitalCertificate, SubjectInfo


@dataclass(frozen=True)
class ProtocolAttackResult:
    attack_id: str
    attack_name: str
    defense_enabled: bool
    attack_succeeded: bool
    intercepted_plaintext: str
    details: str
    recommendation: str


def simulate_mitm_attack(
    ca: CertificateAuthority,
    enable_ca_verification: bool = True,
    message: str = "TOP_SECRET_TRANSFER: approve_budget=50000",
    key_bits: int = 512,
) -> ProtocolAttackResult:
    """Simulate Eve replacing Bob's public key with her own during key exchange."""
    bob_pub, _bob_priv = generate_keypair(key_bits=key_bits)
    eve_pub, eve_priv = generate_keypair(key_bits=key_bits)

    bob_cert = ca.issue_certificate(
        CertificateSigningRequest(
            subject=SubjectInfo(id="bob", display_name="Bob", role="user"),
            public_key=bob_pub,
        )
    )

    # Eve forges a certificate claiming to be Bob, replacing public_key with Eve's key.
    forged_dict = bob_cert.to_dict()
    forged_dict["public_key"] = eve_pub.to_dict()
    forged_cert = DigitalCertificate.from_dict(forged_dict)

    if enable_ca_verification:
        verify_res = ca.verify_certificate(forged_cert, expected_subject_id="bob")
        if not verify_res.valid:
            return ProtocolAttackResult(
                attack_id="ATK-03",
                attack_name="Man-in-the-Middle (Public Key Substitution)",
                defense_enabled=True,
                attack_succeeded=False,
                intercepted_plaintext="",
                details=f"Alice rejected Eve's forged certificate: {verify_res.reason}",
                recommendation="Always enforce Root CA certificate verification and CRL checks before encrypting.",
            )

    # Without CA verification, Alice blindly encrypts with Eve's substituted public key.
    cipher = encrypt_bytes(message.encode("utf-8"), forged_cert.extract_public_key(), padding="PKCS1_V1_5")
    stolen = decrypt_bytes(cipher, eve_priv, padding="PKCS1_V1_5").decode("utf-8")
    return ProtocolAttackResult(
        attack_id="ATK-03",
        attack_name="Man-in-the-Middle (Public Key Substitution)",
        defense_enabled=False,
        attack_succeeded=True,
        intercepted_plaintext=stolen,
        details="CA verification was disabled; Alice encrypted with Eve's substituted key and Eve decrypted the plaintext.",
        recommendation="Enable Root CA digital certificate verification to bind public keys to verified identities.",
    )


def simulate_tamper_attack(
    message: str = "Approve deployment to production cluster #3.",
    key_bits: int = 512,
) -> ProtocolAttackResult:
    """Flip 1 bit in an encrypted packet in transit and verify receiver catches tampering."""
    alice_pub, alice_priv = generate_keypair(key_bits=key_bits)
    bob_pub, bob_priv = generate_keypair(key_bits=key_bits)

    payload_bytes = message.encode("utf-8")
    sig_hex = sign_bytes(payload_bytes, alice_priv)
    chunks = encrypt_bytes(payload_bytes, bob_pub, padding="PKCS1_V1_5")

    # Eve flips the least significant bit of the first ciphertext chunk.
    tampered_bytes = bytearray(bytes.fromhex(chunks[0]))
    tampered_bytes[-1] ^= 0x01
    tampered_chunks = [tampered_bytes.hex()] + chunks[1:]

    try:
        recovered = decrypt_bytes(tampered_chunks, bob_priv, padding="PKCS1_V1_5")
        sig_ok = verify_bytes(recovered, sig_hex, alice_pub)
        if not sig_ok:
            return ProtocolAttackResult(
                attack_id="ATK-04",
                attack_name="In-Transit Ciphertext Bit-Flip Tampering",
                defense_enabled=True,
                attack_succeeded=False,
                intercepted_plaintext="",
                details="Ciphertext bit-flip produced altered plaintext; SHA-256 + RSA signature verification rejected the packet.",
                recommendation="Combine authenticated padding with Sign-then-Encrypt / Encrypt-then-Sign.",
            )
    except ValueError as exc:
        return ProtocolAttackResult(
            attack_id="ATK-04",
            attack_name="In-Transit Ciphertext Bit-Flip Tampering",
            defense_enabled=True,
            attack_succeeded=False,
            intercepted_plaintext="",
            details=f"Tampered ciphertext immediately failed PKCS#1 v1.5 integrity/padding check ({exc}) and was dropped.",
            recommendation="Keep PKCS#1/OAEP padding and digital signature verification enabled.",
        )

    return ProtocolAttackResult(
        attack_id="ATK-04",
        attack_name="In-Transit Ciphertext Bit-Flip Tampering",
        defense_enabled=True,
        attack_succeeded=True,
        intercepted_plaintext="",
        details="Unexpectedly accepted tampered ciphertext.",
        recommendation="Investigate signature verification pipeline.",
    )


def simulate_replay_attack(
    enable_replay_guard: bool = True,
    message: str = "TRANSFER_ORDER: send_wire_transfer(amount=10000)",
    key_bits: int = 512,
) -> ProtocolAttackResult:
    """Capture a legitimate signed & encrypted packet and replay it a second time."""
    alice_pub, alice_priv = generate_keypair(key_bits=key_bits)
    bob_pub, bob_priv = generate_keypair(key_bits=key_bits)

    packet_body: Dict[str, Any] = {
        "text": message,
        "timestamp": int(time.time()),
        "nonce": secrets.token_hex(16),
    }
    raw_body = json.dumps(packet_body, sort_keys=True).encode("utf-8")
    sig_hex = sign_bytes(raw_body, alice_priv)
    chunks = encrypt_bytes(raw_body, bob_pub, padding="PKCS1_V1_5")

    seen_nonces: Set[str] = set()

    def receive_packet(cipher_chunks: list[str], signature: str) -> tuple[bool, str]:
        decrypted = decrypt_bytes(cipher_chunks, bob_priv, padding="PKCS1_V1_5")
        if not verify_bytes(decrypted, signature, alice_pub):
            return False, "Invalid signature"
        parsed = json.loads(decrypted.decode("utf-8"))
        if enable_replay_guard:
            nonce = parsed["nonce"]
            age = abs(int(time.time()) - int(parsed["timestamp"]))
            if age > 300:
                return False, "Timestamp outside acceptable 300s window"
            if nonce in seen_nonces:
                return False, f"Duplicate nonce '{nonce[:12]}...' detected — replay blocked!"
            seen_nonces.add(nonce)
        return True, parsed["text"]

    # 1st delivery (legitimate)
    ok1, _ = receive_packet(chunks, sig_hex)
    assert ok1

    # 2nd delivery (Eve replays identical captured packet)
    ok2, info2 = receive_packet(chunks, sig_hex)
    if not ok2:
        return ProtocolAttackResult(
            attack_id="ATK-05",
            attack_name="Packet Replay Attack",
            defense_enabled=True,
            attack_succeeded=False,
            intercepted_plaintext="",
            details=f"Replayed packet was rejected by ReplayGuard: {info2}",
            recommendation="Always embed monotonic sequence numbers or cryptographically random Nonce + Timestamp inside the signed payload.",
        )

    return ProtocolAttackResult(
        attack_id="ATK-05",
        attack_name="Packet Replay Attack",
        defense_enabled=False,
        attack_succeeded=True,
        intercepted_plaintext=info2,
        details="ReplayGuard was disabled; receiver executed the replayed legitimate ciphertext a second time.",
        recommendation="Enable Nonce + Timestamp anti-replay checks inside the signed message envelope.",
    )
