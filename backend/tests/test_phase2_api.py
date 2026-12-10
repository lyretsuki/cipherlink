"""Phase 2 integration tests for FastAPI REST endpoints and zero-knowledge relay via ASGI."""

from __future__ import annotations

import asyncio
import httpx

from app.main import app, relay_manager, replay_guard


def _run(coro):
    return asyncio.run(coro)


async def _make_client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


def test_health_and_ca_info() -> None:
    async def _case() -> None:
        async with await _make_client() as client:
            r = await client.get("/api/health")
            assert r.status_code == 200
            assert r.json()["status"] == "ok"

            ca = await client.get("/api/ca/info")
            assert ca.status_code == 200
            assert ca.json()["issuer_name"] == "CipherLink-Root-CA"
            assert ca.json()["public_key"]["key_bits"] == 1024

    _run(_case())


def test_end_to_end_seal_relay_open_replay_and_crl_block() -> None:
    async def _case() -> None:
        replay_guard.reset()
        relay_manager.clear_packets()

        async with await _make_client() as client:
            # 1. Generate Alice & Bob keypairs
            alice_keys = (await client.post("/api/crypto/keygen", json={"key_bits": 512})).json()
            bob_keys = (await client.post("/api/crypto/keygen", json={"key_bits": 512})).json()

            # 2. Issue CA certificates
            alice_cert = (
                await client.post(
                    "/api/ca/issue",
                    json={
                        "subject_id": "test-alice",
                        "display_name": "Test Alice",
                        "role": "user",
                        "public_key": alice_keys["public_key"],
                    },
                )
            ).json()
            bob_cert = (
                await client.post(
                    "/api/ca/issue",
                    json={
                        "subject_id": "test-bob",
                        "display_name": "Test Bob",
                        "role": "user",
                        "public_key": bob_keys["public_key"],
                    },
                )
            ).json()

            # 3. Seal >1000 bit message
            long_text = "CipherLink E2EE >1000-bit payload verification! " * 6
            assert len(long_text.encode("utf-8")) * 8 > 1000

            seal_resp = await client.post(
                "/api/crypto/seal",
                json={
                    "sender_id": "test-alice",
                    "receiver_id": "test-bob",
                    "sender_cert_serial": alice_cert["serial_number"],
                    "plaintext": long_text,
                    "sender_private_key": alice_keys["private_key"],
                    "receiver_certificate": bob_cert,
                    "crypto_mode": "RSA_CHUNKED",
                    "padding": "PKCS1_V1_5",
                    "verify_receiver_cert": True,
                },
            )
            assert seal_resp.status_code == 200
            packet = seal_resp.json()["packet"]
            assert packet["plaintext_bits"] > 1000
            assert len(packet["ciphertext_chunks"]) > 1

            # 4. Zero-knowledge relay send & wire-tap log check
            relay_resp = await client.post("/api/relay/send", json={"packet": packet})
            assert relay_resp.status_code == 200
            wire_packets = (await client.get("/api/relay/packets")).json()
            assert len(wire_packets) == 1
            wire_packet = wire_packets[0]
            assert wire_packet["msg_id"] == packet["msg_id"]

            # 5. Open packet at receiver (1st time succeeds)
            open_resp = await client.post(
                "/api/crypto/open",
                json={
                    "packet": wire_packet,
                    "receiver_private_key": bob_keys["private_key"],
                    "sender_certificate": alice_cert,
                    "verify_sender_cert": True,
                    "enforce_replay_guard": True,
                },
            )
            assert open_resp.status_code == 200
            opened = open_resp.json()
            assert opened["ok"] is True
            assert opened["plaintext"] == long_text
            assert opened["signature_ok"] is True
            assert opened["replay_ok"] is True

            # 6. Replay exact same packet -> blocked!
            replay_resp = await client.post(
                "/api/crypto/open",
                json={
                    "packet": wire_packet,
                    "receiver_private_key": bob_keys["private_key"],
                    "sender_certificate": alice_cert,
                    "verify_sender_cert": True,
                    "enforce_replay_guard": True,
                },
            )
            assert replay_resp.status_code == 200
            assert replay_resp.json()["ok"] is False
            assert replay_resp.json()["replay_ok"] is False

            # 7. Revoke Bob's certificate -> subsequent seal to Bob fails CA check
            rev = await client.post(
                "/api/ca/revoke",
                json={"serial_number": bob_cert["serial_number"], "reason": "test_revoke"},
            )
            assert rev.status_code == 200

            seal_revoked = await client.post(
                "/api/crypto/seal",
                json={
                    "sender_id": "test-alice",
                    "receiver_id": "test-bob",
                    "sender_cert_serial": alice_cert["serial_number"],
                    "plaintext": "Should be rejected due to CRL",
                    "sender_private_key": alice_keys["private_key"],
                    "receiver_certificate": bob_cert,
                    "verify_receiver_cert": True,
                },
            )
            assert seal_revoked.status_code == 400
            assert "revoked" in seal_revoked.json()["detail"].lower()

    _run(_case())


def test_attack_lab_and_benchmark_endpoints() -> None:
    async def _case() -> None:
        async with await _make_client() as client:
            r1 = await client.post("/api/attacks/rsa-crack", json={"key_bits": 48, "timeout_sec": 3.0})
            assert r1.status_code == 200
            assert r1.json()["succeeded"] is True

            r2 = await client.post("/api/attacks/mitm", json={"enable_ca_verification": True, "key_bits": 512})
            assert r2.status_code == 200
            assert r2.json()["attack_succeeded"] is False

            r3 = await client.post("/api/attacks/tamper", json={"key_bits": 512})
            assert r3.status_code == 200
            assert r3.json()["attack_succeeded"] is False

            r4 = await client.post("/api/attacks/replay", json={"enable_replay_guard": True, "key_bits": 512})
            assert r4.status_code == 200
            assert r4.json()["attack_succeeded"] is False

            bm = await client.post("/api/attacks/benchmark", json={"key_bits_list": [512], "payload_bytes": 512})
            assert bm.status_code == 200
            assert len(bm.json()["results"]) == 1

            vuln_audit = await client.post(
                "/api/attacks/audit",
                json={"target_key_bits": 48, "ca_enabled": False, "replay_guard_enabled": False},
            )
            assert vuln_audit.status_code == 200
            assert vuln_audit.json()["score"] < 30
            assert len(vuln_audit.json()["steps"]) == 5
            assert "存在高危漏洞" in vuln_audit.json()["report_markdown"]

            safe_audit = await client.post(
                "/api/attacks/audit",
                json={"target_key_bits": 1024, "ca_enabled": True, "replay_guard_enabled": True},
            )
            assert safe_audit.status_code == 200
            assert safe_audit.json()["score"] == 100
            assert "安全达标" in safe_audit.json()["report_markdown"]

    _run(_case())
