"""Data models for lightweight PKI / X.509-like JSON digital certificates and CRL."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from typing import Any, Dict, Optional

from app.crypto_core.rsa import RSAPublicKey


@dataclass(frozen=True)
class SubjectInfo:
    id: str
    display_name: str
    role: str = "user"  # "user" | "service" | "ca"


@dataclass(frozen=True)
class CertificateSigningRequest:
    subject: SubjectInfo
    public_key: RSAPublicKey
    validity_days: int = 365


@dataclass(frozen=True)
class DigitalCertificate:
    version: str
    serial_number: str
    subject: SubjectInfo
    issuer: str
    public_key: Dict[str, Any]
    valid_from: str
    valid_to: str
    ca_signature: str

    def tbs_canonical_bytes(self) -> bytes:
        """Canonical JSON bytes of the To-Be-Signed (TBS) certificate fields."""
        tbs = {
            "version": self.version,
            "serial_number": self.serial_number,
            "subject": asdict(self.subject),
            "issuer": self.issuer,
            "public_key": self.public_key,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
        }
        return json.dumps(tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "serial_number": self.serial_number,
            "subject": asdict(self.subject),
            "issuer": self.issuer,
            "public_key": self.public_key,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "ca_signature": self.ca_signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DigitalCertificate":
        subj = data["subject"]
        return cls(
            version=data["version"],
            serial_number=data["serial_number"],
            subject=SubjectInfo(
                id=subj["id"],
                display_name=subj["display_name"],
                role=subj.get("role", "user"),
            ),
            issuer=data["issuer"],
            public_key=data["public_key"],
            valid_from=data["valid_from"],
            valid_to=data["valid_to"],
            ca_signature=data["ca_signature"],
        )

    def extract_public_key(self) -> RSAPublicKey:
        return RSAPublicKey.from_dict(self.public_key)


@dataclass(frozen=True)
class CRLRecord:
    serial_number: str
    revoked_at: str
    reason: str


@dataclass(frozen=True)
class CertificateVerificationResult:
    valid: bool
    reason: str
    serial_number: Optional[str] = None
    subject_id: Optional[str] = None
    signature_ok: bool = False
    not_expired: bool = False
    not_revoked: bool = False
    identity_match: bool = True
