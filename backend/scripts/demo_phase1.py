"""Interactive CLI verification demo for Phase 1 (custom RSA, PKI/CA, attacks, benchmark)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

# Ensure `backend/` is on sys.path when invoked directly.
BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.attack_lab.benchmark import run_crypto_benchmark
from app.attack_lab.protocol_attacks import (
    simulate_mitm_attack,
    simulate_replay_attack,
    simulate_tamper_attack,
)
from app.attack_lab.rsa_crack import crack_rsa_key
from app.crypto_core.rsa import decrypt_bytes, encrypt_bytes, generate_keypair
from app.crypto_core.signature import sha256_hex, sign_bytes, verify_bytes
from app.pki_ca.ca_service import CertificateAuthority
from app.pki_ca.models import CertificateSigningRequest, SubjectInfo


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(f"  {title}")
    print("=" * 72)


def main() -> None:
    section("1. 自主 RSA 密钥生成 + >1000 bit 长消息分块加解密与数字签名")
    alice_pub, alice_priv = generate_keypair(key_bits=1024)
    bob_pub, bob_priv = generate_keypair(key_bits=1024)
    print(f"Alice 模数位数: {alice_pub.n.bit_length()} bit, 公钥指数 e = {alice_pub.e}")
    print(f"Bob   模数位数: {bob_pub.n.bit_length()} bit, 公钥指数 e = {bob_pub.e}")

    long_text = (
        "[CipherLink 机密通信测试] 本消息用于测试《密码学及应用》自主实现 RSA 对超过 1000 bit 长消息的分块加密、解密与数字签名验证。"
        "Alice 向 Bob 发送 2026 Q4 预算审批密文，并附带完整 SHA-256 摘要签名，确保机密性、完整性与来源不可否认性。"
    )
    raw = long_text.encode("utf-8")
    print(f"明文长度: {len(raw)} 字节 = {len(raw) * 8} bit (>1000 bit: {len(raw) * 8 > 1000})")

    sig = sign_bytes(raw, alice_priv)
    chunks = encrypt_bytes(raw, bob_pub, padding="PKCS1_V1_5")
    print(f"SHA-256 摘要: {sha256_hex(raw)}")
    print(f"分块数量: {len(chunks)} 块, 第 1 块密文前 48 字符: {chunks[0][:48]}...")

    recovered = decrypt_bytes(chunks, bob_priv, padding="PKCS1_V1_5", use_crt=True)
    sig_ok = verify_bytes(recovered, sig, alice_pub)
    print(f"解密还原一致: {recovered == raw} | 数字签名验签通过: {sig_ok}")

    section("2. 轻量级 PKI / CA 数字证书签发、验签与 CRL 吊销")
    ca = CertificateAuthority(ca_key_bits=1024)
    bob_cert = ca.issue_certificate(
        CertificateSigningRequest(
            subject=SubjectInfo(id="bob", display_name="Bob", role="user"),
            public_key=bob_pub,
            validity_days=365,
        )
    )
    print(f"已签发证书序列号: {bob_cert.serial_number}, 签发者: {bob_cert.issuer}")
    print("证书 JSON 预览:", json.dumps(bob_cert.to_dict(), ensure_ascii=False)[:220] + "...")
    v_ok = ca.verify_certificate(bob_cert, expected_subject_id="bob")
    print(f"正常验签结果: valid={v_ok.valid} ({v_ok.reason})")

    ca.revoke_certificate(bob_cert.serial_number, reason="key_compromise")
    v_rev = ca.verify_certificate(bob_cert, expected_subject_id="bob")
    print(f"吊销后验签结果: valid={v_rev.valid} ({v_rev.reason})")

    section("3. 红队攻防对照测试 (ATK-01 ~ ATK-05)")
    # ATK-01: 48-bit weak RSA
    weak_pub, _ = generate_keypair(key_bits=48)
    weak_secret = "Secret encrypted by weak 48-bit RSA key!"
    weak_chunks = encrypt_bytes(weak_secret.encode("utf-8"), weak_pub, padding="NONE")
    r1 = crack_rsa_key(weak_pub, ciphertext_chunks=weak_chunks, padding="NONE", timeout_sec=3.0)
    print(f"[ATK-01] 48-bit 弱模数分解: succeeded={r1.succeeded}, 耗时={r1.elapsed_ms} ms, 还原明文='{r1.recovered_plaintext}'")

    # ATK-02: 1024-bit strong RSA
    r2 = crack_rsa_key(bob_pub, timeout_sec=0.5)
    print(f"[ATK-02] 1024-bit 强模数分解: succeeded={r2.succeeded}, 耗时={r2.elapsed_ms} ms (安全)")

    # ATK-03: MITM
    r3_off = simulate_mitm_attack(ca, enable_ca_verification=False, key_bits=512)
    r3_on = simulate_mitm_attack(ca, enable_ca_verification=True, key_bits=512)
    print(f"[ATK-03] MITM (关闭CA): attack_succeeded={r3_off.attack_succeeded} | 窃取明文='{r3_off.intercepted_plaintext}'")
    print(f"[ATK-03] MITM (开启CA): attack_succeeded={r3_on.attack_succeeded} | {r3_on.details}")

    # ATK-04: Tamper
    r4 = simulate_tamper_attack(key_bits=512)
    print(f"[ATK-04] 密文1-bit篡改: attack_succeeded={r4.attack_succeeded} | {r4.details}")

    # ATK-05: Replay
    r5_off = simulate_replay_attack(enable_replay_guard=False, key_bits=512)
    r5_on = simulate_replay_attack(enable_replay_guard=True, key_bits=512)
    print(f"[ATK-05] 重放攻击 (关闭防重放): attack_succeeded={r5_off.attack_succeeded}")
    print(f"[ATK-05] 重放攻击 (开启防重放): attack_succeeded={r5_on.attack_succeeded} | {r5_on.details}")

    section("4. 性能 Benchmark (CRT 加速 vs 纯 RSA 分块 vs RSA+AES-GCM 混合加密)")
    rows = run_crypto_benchmark(key_bits_list=(512, 1024), payload_bytes=1024)
    for row in rows:
        print(
            f"模数={row['key_bits']:4d}bit | 密钥生成={row['keygen_ms']:6.2f}ms | "
            f"RSA分块加密={row['rsa_chunked_encrypt_ms']:5.2f}ms | "
            f"RSA解密(CRT)={row['rsa_chunked_decrypt_crt_ms']:6.2f}ms vs "
            f"(无CRT)={row['rsa_chunked_decrypt_nocrt_ms']:6.2f}ms (加速 {row['crt_speedup']}x) | "
            f"混合加密={row['hybrid_encrypt_ms']:4.2f}ms / 解密={row['hybrid_decrypt_ms']:4.2f}ms"
        )


if __name__ == "__main__":
    main()
