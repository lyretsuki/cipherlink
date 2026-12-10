"""Phase 1 unit tests: custom RSA, signatures, PKI/CA, and red-team attack suite."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from app.attack_lab.protocol_attacks import (
    simulate_mitm_attack,
    simulate_replay_attack,
    simulate_tamper_attack,
)
from app.attack_lab.rsa_crack import crack_rsa_key
from app.crypto_core.rsa import decrypt_bytes, encrypt_bytes, generate_keypair
from app.crypto_core.signature import sign_bytes, verify_bytes
from app.pki_ca.ca_service import CertificateAuthority
from app.pki_ca.models import CertificateSigningRequest, DigitalCertificate, SubjectInfo


def test_rsa_long_message_over_1000_bits_pkcs1() -> None:
    pub, priv = generate_keypair(key_bits=1024)
    assert pub.n.bit_length() == 1024

    # Construct a >2000 bit UTF-8 message containing Chinese + ASCII
    long_msg = ("《密码学及应用》CipherLink 端到端加密长消息测试 payload 1234567890! " * 8).encode("utf-8")
    assert len(long_msg) * 8 > 1000

    chunks = encrypt_bytes(long_msg, pub, padding="PKCS1_V1_5")
    assert len(chunks) > 1

    dec_crt = decrypt_bytes(chunks, priv, padding="PKCS1_V1_5", use_crt=True)
    dec_nocrt = decrypt_bytes(chunks, priv, padding="PKCS1_V1_5", use_crt=False)
    assert dec_crt == long_msg
    assert dec_nocrt == long_msg


def test_rsa_small_modulus_over_32_bits_and_none_padding() -> None:
    pub, priv = generate_keypair(key_bits=48)
    assert pub.n.bit_length() == 48

    # Include leading zero bytes + >1000 bit message to verify length framing fidelity
    payload = b"\x00\x00Hello-RSA-48bit-" + (b"0123456789abcdef" * 10)
    assert len(payload) * 8 > 1000

    chunks = encrypt_bytes(payload, pub, padding="NONE")
    recovered = decrypt_bytes(chunks, priv, padding="NONE")
    assert recovered == payload


def test_digital_signature_and_tamper_detection() -> None:
    pub, priv = generate_keypair(key_bits=512)
    msg = b"Alice -> Bob: verified encrypted payload"
    sig = sign_bytes(msg, priv)

    assert verify_bytes(msg, sig, pub) is True
    assert verify_bytes(msg + b"!", sig, pub) is False


def test_pki_ca_lifecycle_and_crl(tmp_path: Path) -> None:
    store_file = tmp_path / "ca_state.json"
    ca = CertificateAuthority(ca_key_bits=512, store_path=store_file)

    alice_pub, _ = generate_keypair(key_bits=512)
    cert = ca.issue_certificate(
        CertificateSigningRequest(
            subject=SubjectInfo(id="alice", display_name="Alice", role="user"),
            public_key=alice_pub,
            validity_days=30,
        )
    )

    # Valid certificate check
    res_ok = ca.verify_certificate(cert, expected_subject_id="alice")
    assert res_ok.valid is True
    assert res_ok.signature_ok is True

    # Subject mismatch check
    res_wrong_id = ca.verify_certificate(cert, expected_subject_id="bob")
    assert res_wrong_id.valid is False
    assert res_wrong_id.identity_match is False

    # Forged certificate (tampered public key) check
    eve_pub, _ = generate_keypair(key_bits=512)
    forged_dict = cert.to_dict()
    forged_dict["public_key"] = eve_pub.to_dict()
    forged_cert = DigitalCertificate.from_dict(forged_dict)
    res_forged = ca.verify_certificate(forged_cert, expected_subject_id="alice")
    assert res_forged.valid is False
    assert res_forged.signature_ok is False

    # Expiration check
    future = datetime.now(timezone.utc) + timedelta(days=45)
    res_expired = ca.verify_certificate(cert, expected_subject_id="alice", now=future)
    assert res_expired.valid is False
    assert res_expired.not_expired is False

    # Revocation (CRL) check + persistence reload
    ca.revoke_certificate(cert.serial_number, reason="key_compromise")
    ca_reloaded = CertificateAuthority(store_path=store_file)
    res_revoked = ca_reloaded.verify_certificate(cert, expected_subject_id="alice")
    assert res_revoked.valid is False
    assert res_revoked.not_revoked is False


def test_atk01_and_atk02_rsa_factorization() -> None:
    # ATK-01: 48-bit weak modulus should be factored quickly and plaintext recovered
    weak_pub, _ = generate_keypair(key_bits=48)
    secret_msg = "Weak 48-bit RSA intercepted secret!"
    chunks = encrypt_bytes(secret_msg.encode("utf-8"), weak_pub, padding="NONE")
    res_weak = crack_rsa_key(weak_pub, ciphertext_chunks=chunks, padding="NONE", timeout_sec=3.0)
    assert res_weak.succeeded is True
    assert res_weak.recovered_plaintext == secret_msg

    # ATK-02: 1024-bit modulus should fail factorization within short timeout
    strong_pub, _ = generate_keypair(key_bits=1024)
    res_strong = crack_rsa_key(strong_pub, timeout_sec=0.25)
    assert res_strong.succeeded is False


def test_atk03_atk04_atk05_protocol_attacks() -> None:
    ca = CertificateAuthority(ca_key_bits=512)

    # ATK-03: MITM
    mitm_vulnerable = simulate_mitm_attack(ca, enable_ca_verification=False, key_bits=512)
    assert mitm_vulnerable.attack_succeeded is True

    mitm_protected = simulate_mitm_attack(ca, enable_ca_verification=True, key_bits=512)
    assert mitm_protected.attack_succeeded is False

    # ATK-04: Ciphertext tampering
    tamper_res = simulate_tamper_attack(key_bits=512)
    assert tamper_res.attack_succeeded is False

    # ATK-05: Replay attack
    replay_vulnerable = simulate_replay_attack(enable_replay_guard=False, key_bits=512)
    assert replay_vulnerable.attack_succeeded is True

    replay_protected = simulate_replay_attack(enable_replay_guard=True, key_bits=512)
    assert replay_protected.attack_succeeded is False


def test_hybrid_and_benchmark_if_cryptography_installed() -> None:
    pytest.importorskip("cryptography")
    from app.attack_lab.benchmark import run_crypto_benchmark

    rows = run_crypto_benchmark(key_bits_list=(512,), payload_bytes=512)
    assert len(rows) == 1
    assert rows[0]["key_bits"] == 512
    assert rows[0]["crt_speedup"] > 0
