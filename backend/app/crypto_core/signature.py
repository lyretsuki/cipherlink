"""SHA-256 hashing and RSA digital signature generation/verification."""

from __future__ import annotations

import hashlib

from .rsa import RSAPrivateKey, RSAPublicKey, decrypt_int, encrypt_int

# DER DigestInfo prefix for SHA-256 (RFC 8017 Section 9.2)
_SHA256_DIGEST_INFO_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _emsa_pkcs1_v15_encode(digest: bytes, k: int) -> bytes:
    t = _SHA256_DIGEST_INFO_PREFIX + digest
    ps_len = k - len(t) - 3
    if ps_len < 8:
        raise ValueError("Modulus too short for EMSA-PKCS1-v1_5 SHA-256 encoding.")
    return b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t


def sign_bytes(data: bytes, priv: RSAPrivateKey) -> str:
    """Sign `data` using SHA-256 and RSA private key. Returns hex signature."""
    digest = sha256_bytes(data)
    k = priv.byte_length
    min_pkcs_len = len(_SHA256_DIGEST_INFO_PREFIX) + len(digest) + 11

    if k >= min_pkcs_len:
        em = _emsa_pkcs1_v15_encode(digest, k)
        m_int = int.from_bytes(em, "big")
    else:
        # Fallback for small experimental moduli (< 512 bit) used in cracking demos.
        m_int = int.from_bytes(digest, "big") % priv.n

    sig_int = decrypt_int(m_int, priv, use_crt=True)
    return sig_int.to_bytes(k, "big").hex()


def verify_bytes(data: bytes, signature_hex: str, pub: RSAPublicKey) -> bool:
    """Verify RSA-SHA256 hex signature against `data` and `pub`."""
    try:
        sig_bytes = bytes.fromhex(signature_hex)
        sig_int = int.from_bytes(sig_bytes, "big")
        if sig_int >= pub.n:
            return False
        recovered_int = encrypt_int(sig_int, pub)
    except Exception:
        return False

    digest = sha256_bytes(data)
    k = pub.byte_length
    min_pkcs_len = len(_SHA256_DIGEST_INFO_PREFIX) + len(digest) + 11

    if k >= min_pkcs_len:
        expected_em = _emsa_pkcs1_v15_encode(digest, k)
        try:
            recovered_em = recovered_int.to_bytes(k, "big")
        except OverflowError:
            return False
        return recovered_em == expected_em

    expected_int = int.from_bytes(digest, "big") % pub.n
    return recovered_int == expected_int
