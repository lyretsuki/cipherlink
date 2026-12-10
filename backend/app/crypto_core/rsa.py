"""Self-implemented RSA engine with CRT acceleration, PKCS#1 v1.5 padding, and long-message chunking."""

from __future__ import annotations

from dataclasses import dataclass
import secrets
from typing import Any, Dict, List, Literal, Tuple

from .math_utils import gcd, generate_prime, mod_inverse

PaddingMode = Literal["PKCS1_V1_5", "NONE"]


@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int
    key_bits: int

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": "RSA",
            "key_bits": self.key_bits,
            "n": format(self.n, "x"),
            "e": self.e,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RSAPublicKey":
        n = int(data["n"], 16)
        e = int(data["e"])
        key_bits = int(data.get("key_bits") or n.bit_length())
        return cls(n=n, e=e, key_bits=key_bits)


@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int
    key_bits: int

    @property
    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e, key_bits=self.key_bits)

    @property
    def byte_length(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": "RSA",
            "key_bits": self.key_bits,
            "n": format(self.n, "x"),
            "e": self.e,
            "d": format(self.d, "x"),
            "p": format(self.p, "x"),
            "q": format(self.q, "x"),
            "dp": format(self.dp, "x"),
            "dq": format(self.dq, "x"),
            "qinv": format(self.qinv, "x"),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RSAPrivateKey":
        n = int(data["n"], 16)
        e = int(data["e"])
        d = int(data["d"], 16)
        p = int(data["p"], 16)
        q = int(data["q"], 16)
        dp = int(data["dp"], 16) if "dp" in data else d % (p - 1)
        dq = int(data["dq"], 16) if "dq" in data else d % (q - 1)
        qinv = int(data["qinv"], 16) if "qinv" in data else mod_inverse(q, p)
        key_bits = int(data.get("key_bits") or n.bit_length())
        return cls(n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv, key_bits=key_bits)


def generate_keypair(key_bits: int = 1024, e: int = 65537) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    """Generate an RSA keypair with exact modulus bit length >= 32."""
    if key_bits < 32:
        raise ValueError("RSA modulus size must be at least 32 bits.")

    p_bits = key_bits // 2
    q_bits = key_bits - p_bits

    while True:
        p = generate_prime(p_bits)
        q = generate_prime(q_bits)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != key_bits:
            continue
        phi = (p - 1) * (q - 1)
        if e >= phi:
            # Fallback for very small experimental moduli if custom large e is supplied
            chosen_e = 17 if gcd(17, phi) == 1 else 3
        else:
            chosen_e = e
        if gcd(chosen_e, phi) != 1:
            continue

        d = mod_inverse(chosen_e, phi)
        dp = d % (p - 1)
        dq = d % (q - 1)
        qinv = mod_inverse(q, p)

        pub = RSAPublicKey(n=n, e=chosen_e, key_bits=key_bits)
        priv = RSAPrivateKey(
            n=n,
            e=chosen_e,
            d=d,
            p=p,
            q=q,
            dp=dp,
            dq=dq,
            qinv=qinv,
            key_bits=key_bits,
        )
        return pub, priv


def encrypt_int(m: int, pub: RSAPublicKey) -> int:
    if not (0 <= m < pub.n):
        raise ValueError("Plaintext integer must satisfy 0 <= m < n.")
    return pow(m, pub.e, pub.n)


def decrypt_int(c: int, priv: RSAPrivateKey, use_crt: bool = True) -> int:
    if not (0 <= c < priv.n):
        raise ValueError("Ciphertext integer must satisfy 0 <= c < n.")
    if not use_crt:
        return pow(c, priv.d, priv.n)
    # Chinese Remainder Theorem acceleration (~4x faster for large keys)
    m1 = pow(c % priv.p, priv.dp, priv.p)
    m2 = pow(c % priv.q, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    return m2 + h * priv.q


def _random_nonzero_bytes(length: int) -> bytes:
    out = bytearray()
    while len(out) < length:
        b = secrets.token_bytes(length - len(out))
        out.extend(x for x in b if x != 0)
    return bytes(out[:length])


def _pkcs1_v15_pad(block: bytes, k: int) -> bytes:
    ps_len = k - len(block) - 3
    if ps_len < 8:
        raise ValueError(f"Block too large ({len(block)} bytes) for PKCS#1 v1.5 with modulus {k} bytes.")
    ps = _random_nonzero_bytes(ps_len)
    return b"\x00\x02" + ps + b"\x00" + block


def _pkcs1_v15_unpad(padded: bytes) -> bytes:
    if len(padded) < 11 or padded[0] != 0x00 or padded[1] != 0x02:
        raise ValueError("Invalid PKCS#1 v1.5 padding header.")
    sep = padded.find(b"\x00", 2)
    if sep == -1 or sep < 10:
        raise ValueError("Invalid PKCS#1 v1.5 padding separator.")
    return padded[sep + 1 :]


def encrypt_bytes(
    data: bytes,
    pub: RSAPublicKey,
    padding: PaddingMode = "PKCS1_V1_5",
) -> List[str]:
    """Encrypt arbitrary-length bytes (including >1000 bit messages) into hex ciphertext chunks."""
    k = pub.byte_length
    chunks: List[str] = []

    if padding == "PKCS1_V1_5":
        max_chunk = k - 11
        if max_chunk <= 0:
            raise ValueError(
                f"Modulus size ({pub.key_bits} bits) is too small for PKCS1_V1_5 padding; "
                "use key_bits >= 96 or padding='NONE'."
            )
        if not data:
            blocks = [b""]
        else:
            blocks = [data[i : i + max_chunk] for i in range(0, len(data), max_chunk)]
        for block in blocks:
            em = _pkcs1_v15_pad(block, k)
            m_int = int.from_bytes(em, "big")
            c_int = encrypt_int(m_int, pub)
            chunks.append(c_int.to_bytes(k, "big").hex())
        return chunks

    if padding == "NONE":
        # Raw textbook RSA chunking with a 4-byte length prefix so zero bytes are preserved cleanly.
        max_chunk = (pub.n.bit_length() - 1) // 8
        if max_chunk <= 0:
            raise ValueError("Modulus too small for byte-level chunking.")
        framed = len(data).to_bytes(4, "big") + data
        for i in range(0, len(framed), max_chunk):
            block = framed[i : i + max_chunk]
            if len(block) < max_chunk:
                block = block + b"\x00" * (max_chunk - len(block))
            m_int = int.from_bytes(block, "big")
            c_int = encrypt_int(m_int, pub)
            chunks.append(c_int.to_bytes(k, "big").hex())
        return chunks

    raise ValueError(f"Unsupported padding mode: {padding}")


def decrypt_bytes(
    chunks: List[str],
    priv: RSAPrivateKey,
    padding: PaddingMode = "PKCS1_V1_5",
    use_crt: bool = True,
) -> bytes:
    """Decrypt hex ciphertext chunks back into the original bytes."""
    k = priv.byte_length
    if padding == "PKCS1_V1_5":
        out = bytearray()
        for chunk_hex in chunks:
            c_bytes = bytes.fromhex(chunk_hex)
            c_int = int.from_bytes(c_bytes, "big")
            m_int = decrypt_int(c_int, priv, use_crt=use_crt)
            em = m_int.to_bytes(k, "big")
            out.extend(_pkcs1_v15_unpad(em))
        return bytes(out)

    if padding == "NONE":
        max_chunk = (priv.n.bit_length() - 1) // 8
        raw = bytearray()
        for chunk_hex in chunks:
            c_bytes = bytes.fromhex(chunk_hex)
            c_int = int.from_bytes(c_bytes, "big")
            m_int = decrypt_int(c_int, priv, use_crt=use_crt)
            raw.extend(m_int.to_bytes(max_chunk, "big"))
        if len(raw) < 4:
            raise ValueError("Decrypted payload too short for length framing.")
        total_len = int.from_bytes(raw[:4], "big")
        if total_len > len(raw) - 4:
            raise ValueError("Corrupted length header in decrypted payload.")
        return bytes(raw[4 : 4 + total_len])

    raise ValueError(f"Unsupported padding mode: {padding}")
