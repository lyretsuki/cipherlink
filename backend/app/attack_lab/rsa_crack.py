"""RSA factorization attacks (Pollard's rho / Brent and Fermat) with strict timeouts."""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
import time
from typing import List, Optional, Tuple

from app.crypto_core.math_utils import gcd, is_probable_prime, mod_inverse
from app.crypto_core.rsa import (
    PaddingMode,
    RSAPrivateKey,
    RSAPublicKey,
    decrypt_bytes,
)


@dataclass(frozen=True)
class RSACrackResult:
    attack_id: str
    method: str
    key_bits: int
    succeeded: bool
    elapsed_ms: float
    recovered_p: Optional[str] = None
    recovered_q: Optional[str] = None
    recovered_d: Optional[str] = None
    recovered_plaintext: Optional[str] = None
    analysis: str = ""


def _brent_rho_once(n: int, deadline: float, rng: random.Random) -> Optional[int]:
    if n % 2 == 0:
        return 2
    y = rng.randrange(1, n)
    c = rng.randrange(1, n)
    m = 128
    g, r, q = 1, 1, 1
    x = y
    ys = y

    while g == 1:
        x = y
        for _ in range(r):
            y = (y * y + c) % n
        k = 0
        while k < r and g == 1:
            if time.perf_counter() > deadline:
                return None
            ys = y
            limit = min(m, r - k)
            for _ in range(limit):
                y = (y * y + c) % n
                q = (q * abs(x - y)) % n
            g = gcd(q, n)
            k += m
        r <<= 1

    if g == n:
        while True:
            if time.perf_counter() > deadline:
                return None
            ys = (ys * ys + c) % n
            g = gcd(abs(x - ys), n)
            if g > 1:
                break
    return g if 1 < g < n else None


def pollard_rho_factor(n: int, timeout_sec: float = 3.0) -> Optional[Tuple[int, int]]:
    """Attempt to split RSA modulus n = p * q using Brent's Pollard's rho algorithm."""
    if n < 4 or is_probable_prime(n):
        return None
    deadline = time.perf_counter() + timeout_sec
    rng = random.Random(42)

    # Quick small-prime check first
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        if n % sp == 0:
            return sp, n // sp

    while time.perf_counter() < deadline:
        factor = _brent_rho_once(n, deadline, rng)
        if factor is not None:
            other = n // factor
            return (min(factor, other), max(factor, other))
    return None


def fermat_factor(n: int, timeout_sec: float = 2.0) -> Optional[Tuple[int, int]]:
    """Attempt Fermat factorization (effective when primes p and q are close)."""
    if n % 2 == 0:
        return 2, n // 2
    deadline = time.perf_counter() + timeout_sec
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    b2 = a * a - n
    steps = 0
    while time.perf_counter() < deadline:
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if 1 < p < n:
                return min(p, q), max(p, q)
        a += 1
        b2 = a * a - n
        steps += 1
        if steps % 2048 == 0 and time.perf_counter() >= deadline:
            break
    return None


def crack_rsa_key(
    pub: RSAPublicKey,
    ciphertext_chunks: Optional[List[str]] = None,
    padding: PaddingMode = "NONE",
    method: str = "pollard_rho",
    timeout_sec: float = 3.0,
) -> RSACrackResult:
    """Try to factor `pub.n`, recover private key `d`, and optionally decrypt intercepted chunks."""
    start = time.perf_counter()
    if method == "fermat":
        factors = fermat_factor(pub.n, timeout_sec=timeout_sec)
    else:
        factors = pollard_rho_factor(pub.n, timeout_sec=timeout_sec)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    attack_id = "ATK-01" if pub.key_bits <= 64 else "ATK-02"
    if factors is None:
        return RSACrackResult(
            attack_id=attack_id,
            method=method,
            key_bits=pub.key_bits,
            succeeded=False,
            elapsed_ms=round(elapsed_ms, 2),
            analysis=(
                f"Factorization timed out after {timeout_sec:.1f}s for {pub.key_bits}-bit modulus. "
                "The Integer Factorization Problem (IFP) remains computationally infeasible at this key size."
            ),
        )

    p, q = factors
    phi = (p - 1) * (q - 1)
    d = mod_inverse(pub.e, phi)
    recovered_priv = RSAPrivateKey(
        n=pub.n,
        e=pub.e,
        d=d,
        p=p,
        q=q,
        dp=d % (p - 1),
        dq=d % (q - 1),
        qinv=mod_inverse(q, p),
        key_bits=pub.key_bits,
    )

    recovered_text: Optional[str] = None
    if ciphertext_chunks is not None:
        raw = decrypt_bytes(ciphertext_chunks, recovered_priv, padding=padding)
        recovered_text = raw.decode("utf-8", errors="replace")

    return RSACrackResult(
        attack_id=attack_id,
        method=method,
        key_bits=pub.key_bits,
        succeeded=True,
        elapsed_ms=round(elapsed_ms, 2),
        recovered_p=format(p, "x"),
        recovered_q=format(q, "x"),
        recovered_d=format(d, "x"),
        recovered_plaintext=recovered_text,
        analysis=(
            f"Modulus ({pub.key_bits}-bit) factored in {elapsed_ms:.2f} ms using {method}. "
            "Private key d was fully reconstructed. Mitigation: use >= 1024-bit (recommended 2048-bit) modulus."
        ),
    )
