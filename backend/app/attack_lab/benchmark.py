"""Performance benchmark comparing RSA key sizes, CRT acceleration, and hybrid AES-GCM mode."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Sequence

from app.crypto_core.hybrid import hybrid_decrypt, hybrid_encrypt
from app.crypto_core.rsa import decrypt_bytes, encrypt_bytes, generate_keypair


def run_crypto_benchmark(
    key_bits_list: Sequence[int] = (512, 1024),
    payload_bytes: int = 1024,
) -> List[Dict[str, Any]]:
    """Measure keygen, RSA chunked encrypt/decrypt (CRT vs no-CRT), and hybrid AES-GCM timings."""
    payload = ("CipherLink-Benchmark-" * ((payload_bytes // 21) + 1)).encode("utf-8")[:payload_bytes]
    results: List[Dict[str, Any]] = []

    for bits in key_bits_list:
        t0 = time.perf_counter()
        pub, priv = generate_keypair(key_bits=bits)
        keygen_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        chunks = encrypt_bytes(payload, pub, padding="PKCS1_V1_5")
        rsa_enc_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        dec_crt = decrypt_bytes(chunks, priv, padding="PKCS1_V1_5", use_crt=True)
        rsa_dec_crt_ms = (time.perf_counter() - t2) * 1000.0
        assert dec_crt == payload

        t3 = time.perf_counter()
        dec_nocrt = decrypt_bytes(chunks, priv, padding="PKCS1_V1_5", use_crt=False)
        rsa_dec_nocrt_ms = (time.perf_counter() - t3) * 1000.0
        assert dec_nocrt == payload

        t4 = time.perf_counter()
        bundle = hybrid_encrypt(payload, pub, padding="PKCS1_V1_5")
        hybrid_enc_ms = (time.perf_counter() - t4) * 1000.0

        t5 = time.perf_counter()
        dec_hyb = hybrid_decrypt(bundle, priv, padding="PKCS1_V1_5")
        hybrid_dec_ms = (time.perf_counter() - t5) * 1000.0
        assert dec_hyb == payload

        results.append(
            {
                "key_bits": bits,
                "payload_bytes": payload_bytes,
                "rsa_chunk_count": len(chunks),
                "keygen_ms": round(keygen_ms, 2),
                "rsa_chunked_encrypt_ms": round(rsa_enc_ms, 2),
                "rsa_chunked_decrypt_crt_ms": round(rsa_dec_crt_ms, 2),
                "rsa_chunked_decrypt_nocrt_ms": round(rsa_dec_nocrt_ms, 2),
                "crt_speedup": round(rsa_dec_nocrt_ms / max(rsa_dec_crt_ms, 0.001), 2),
                "hybrid_encrypt_ms": round(hybrid_enc_ms, 2),
                "hybrid_decrypt_ms": round(hybrid_dec_ms, 2),
            }
        )

    return results
