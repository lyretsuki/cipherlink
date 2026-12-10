"""Hybrid encryption comparison mode: custom RSA key encapsulation + AES-256-GCM."""

from __future__ import annotations

import secrets
from typing import Any, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .rsa import PaddingMode, RSAPrivateKey, RSAPublicKey, decrypt_bytes, encrypt_bytes


def hybrid_encrypt(
    data: bytes,
    pub: RSAPublicKey,
    padding: PaddingMode = "PKCS1_V1_5",
) -> Dict[str, Any]:
    """Encrypt arbitrary bytes with a fresh AES-256-GCM session key wrapped by custom RSA."""
    aes_key = secrets.token_bytes(32)  # 256-bit session key
    nonce = secrets.token_bytes(12)  # 96-bit GCM nonce
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, data, associated_data=None)

    encrypted_key_chunks = encrypt_bytes(aes_key, pub, padding=padding)
    return {
        "encrypted_key_chunks": encrypted_key_chunks,
        "aes_nonce": nonce.hex(),
        "aes_ciphertext": ciphertext.hex(),
    }


def hybrid_decrypt(
    bundle: Dict[str, Any],
    priv: RSAPrivateKey,
    padding: PaddingMode = "PKCS1_V1_5",
) -> bytes:
    """Unwrap AES-256-GCM session key via custom RSA and decrypt payload."""
    aes_key = decrypt_bytes(bundle["encrypted_key_chunks"], priv, padding=padding)
    nonce = bytes.fromhex(bundle["aes_nonce"])
    ciphertext = bytes.fromhex(bundle["aes_ciphertext"])
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
