"""Lightweight Root Certificate Authority (CA) implementation."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Dict, List, Optional

from app.crypto_core.rsa import RSAPrivateKey, RSAPublicKey, generate_keypair
from app.crypto_core.signature import sign_bytes, verify_bytes

from .models import (
    CRLRecord,
    CertificateSigningRequest,
    CertificateVerificationResult,
    DigitalCertificate,
    SubjectInfo,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class CertificateAuthority:
    """In-memory (with optional JSON persistence) Root CA for issuing and verifying certificates."""

    def __init__(
        self,
        issuer_name: str = "CipherLink-Root-CA",
        ca_key_bits: int = 1024,
        store_path: Optional[Path] = None,
    ) -> None:
        self.issuer_name = issuer_name
        self.store_path = Path(store_path) if store_path else None
        self._counter = 0
        self._certs: Dict[str, DigitalCertificate] = {}
        self._crl: Dict[str, CRLRecord] = {}

        if self.store_path and self.store_path.exists():
            self._load()
        else:
            self.public_key, self._private_key = generate_keypair(key_bits=ca_key_bits)
            if self.store_path:
                self._save()

    def _next_serial(self) -> str:
        self._counter += 1
        date_tag = _utc_now().strftime("%Y%m%d")
        return f"CERT-{date_tag}-{self._counter:04d}"

    def issue_certificate(self, csr: CertificateSigningRequest) -> DigitalCertificate:
        now = _utc_now()
        valid_from = _iso_utc(now)
        valid_to = _iso_utc(now + timedelta(days=csr.validity_days))
        serial = self._next_serial()

        unsigned = DigitalCertificate(
            version="1.0",
            serial_number=serial,
            subject=csr.subject,
            issuer=self.issuer_name,
            public_key=csr.public_key.to_dict(),
            valid_from=valid_from,
            valid_to=valid_to,
            ca_signature="",
        )
        sig_hex = sign_bytes(unsigned.tbs_canonical_bytes(), self._private_key)
        cert = DigitalCertificate(
            version=unsigned.version,
            serial_number=unsigned.serial_number,
            subject=unsigned.subject,
            issuer=unsigned.issuer,
            public_key=unsigned.public_key,
            valid_from=unsigned.valid_from,
            valid_to=unsigned.valid_to,
            ca_signature=sig_hex,
        )
        self._certs[serial] = cert
        self._save()
        return cert

    def revoke_certificate(self, serial_number: str, reason: str = "key_compromise") -> CRLRecord:
        if serial_number not in self._certs:
            raise KeyError(f"Certificate {serial_number} not found.")
        record = CRLRecord(
            serial_number=serial_number,
            revoked_at=_iso_utc(_utc_now()),
            reason=reason,
        )
        self._crl[serial_number] = record
        self._save()
        return record

    def is_revoked(self, serial_number: str) -> bool:
        return serial_number in self._crl

    def get_certificate(self, serial_number: str) -> Optional[DigitalCertificate]:
        return self._certs.get(serial_number)

    def get_latest_certificate_for_subject(self, subject_id: str) -> Optional[DigitalCertificate]:
        matches = [c for c in self._certs.values() if c.subject.id == subject_id]
        if not matches:
            return None
        return matches[-1]

    def list_certificates(self) -> List[DigitalCertificate]:
        return list(self._certs.values())

    def list_crl(self) -> List[CRLRecord]:
        return list(self._crl.values())

    def verify_certificate(
        self,
        cert: DigitalCertificate,
        expected_subject_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> CertificateVerificationResult:
        """Verify CA signature, validity window, CRL revocation, and optional subject identity."""
        check_time = now or _utc_now()
        sig_ok = verify_bytes(cert.tbs_canonical_bytes(), cert.ca_signature, self.public_key)
        if not sig_ok:
            return CertificateVerificationResult(
                valid=False,
                reason="CA signature verification failed (forged or tampered certificate).",
                serial_number=cert.serial_number,
                subject_id=cert.subject.id,
                signature_ok=False,
                not_expired=False,
                not_revoked=not self.is_revoked(cert.serial_number),
                identity_match=(expected_subject_id is None or cert.subject.id == expected_subject_id),
            )

        valid_from = _parse_iso_utc(cert.valid_from)
        valid_to = _parse_iso_utc(cert.valid_to)
        not_expired = valid_from <= check_time <= valid_to
        if not not_expired:
            return CertificateVerificationResult(
                valid=False,
                reason="Certificate is expired or not yet valid.",
                serial_number=cert.serial_number,
                subject_id=cert.subject.id,
                signature_ok=True,
                not_expired=False,
                not_revoked=not self.is_revoked(cert.serial_number),
                identity_match=(expected_subject_id is None or cert.subject.id == expected_subject_id),
            )

        not_revoked = not self.is_revoked(cert.serial_number)
        if not not_revoked:
            return CertificateVerificationResult(
                valid=False,
                reason=f"Certificate {cert.serial_number} has been revoked in CRL.",
                serial_number=cert.serial_number,
                subject_id=cert.subject.id,
                signature_ok=True,
                not_expired=True,
                not_revoked=False,
                identity_match=(expected_subject_id is None or cert.subject.id == expected_subject_id),
            )

        identity_match = expected_subject_id is None or cert.subject.id == expected_subject_id
        if not identity_match:
            return CertificateVerificationResult(
                valid=False,
                reason=f"Certificate subject '{cert.subject.id}' does not match expected '{expected_subject_id}'.",
                serial_number=cert.serial_number,
                subject_id=cert.subject.id,
                signature_ok=True,
                not_expired=True,
                not_revoked=True,
                identity_match=False,
            )

        return CertificateVerificationResult(
            valid=True,
            reason="Certificate is valid and trusted by Root CA.",
            serial_number=cert.serial_number,
            subject_id=cert.subject.id,
            signature_ok=True,
            not_expired=True,
            not_revoked=True,
            identity_match=True,
        )

    def _save(self) -> None:
        if not self.store_path:
            return
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "issuer_name": self.issuer_name,
            "counter": self._counter,
            "ca_private_key": self._private_key.to_dict(),
            "certificates": [c.to_dict() for c in self._certs.values()],
            "crl": [asdict(r) for r in self._crl.values()],
        }
        self.store_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _load(self) -> None:
        assert self.store_path is not None
        data = json.loads(self.store_path.read_text(encoding="utf-8"))
        self.issuer_name = data["issuer_name"]
        self._counter = int(data["counter"])
        self._private_key = RSAPrivateKey.from_dict(data["ca_private_key"])
        self.public_key = self._private_key.public_key
        self._certs = {
            c["serial_number"]: DigitalCertificate.from_dict(c) for c in data.get("certificates", [])
        }
        self._crl = {
            r["serial_number"]: CRLRecord(**r) for r in data.get("crl", [])
        }
