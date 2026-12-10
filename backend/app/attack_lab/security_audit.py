"""Pure deterministic security audit runner generating Markdown cryptanalysis reports."""

from __future__ import annotations

from dataclasses import asdict
import time
from typing import Any, Dict, List

from app.attack_lab.benchmark import run_crypto_benchmark
from app.attack_lab.protocol_attacks import (
    simulate_mitm_attack,
    simulate_replay_attack,
    simulate_tamper_attack,
)
from app.attack_lab.rsa_crack import crack_rsa_key
from app.crypto_core.rsa import encrypt_bytes, generate_keypair
from app.pki_ca.ca_service import CertificateAuthority


def _compute_score(target_key_bits: int, ca_enabled: bool, replay_guard_enabled: bool) -> int:
    score = 100
    if target_key_bits < 1024:
        score -= 45 if target_key_bits <= 64 else 20
    if not ca_enabled:
        score -= 30
    if not replay_guard_enabled:
        score -= 20
    return max(0, score)


def run_full_security_audit(
    ca: CertificateAuthority,
    target_key_bits: int = 48,
    ca_enabled: bool = False,
    replay_guard_enabled: bool = False,
) -> Dict[str, Any]:
    """Run all 5 cryptanalysis/protocol tests + benchmark and generate a Markdown report."""
    t0 = time.perf_counter()
    steps: List[Dict[str, Any]] = []

    # 1. RSA factorization test on target_key_bits
    ts = time.perf_counter()
    pub, _ = generate_keypair(key_bits=target_key_bits)
    pad = "NONE" if target_key_bits < 96 else "PKCS1_V1_5"
    chunks = encrypt_bytes(b"CipherLink-Audit-Probe-Secret", pub, padding=pad)
    rsa_res = asdict(
        crack_rsa_key(
            pub,
            ciphertext_chunks=chunks,
            padding=pad,
            method="pollard_rho",
            timeout_sec=1.5 if target_key_bits <= 64 else 0.5,
        )
    )
    steps.append(
        {
            "id": rsa_res["attack_id"],
            "name": "RSA 模数质因数分解 (Pollard's rho)",
            "elapsed_ms": round((time.perf_counter() - ts) * 1000.0, 2),
            "result": rsa_res,
        }
    )

    # 2. MITM test
    ts = time.perf_counter()
    mitm_res = asdict(simulate_mitm_attack(ca, enable_ca_verification=ca_enabled, key_bits=512))
    steps.append(
        {
            "id": "ATK-03",
            "name": "中间人公钥替换 (MITM)",
            "elapsed_ms": round((time.perf_counter() - ts) * 1000.0, 2),
            "result": mitm_res,
        }
    )

    # 3. Ciphertext 1-bit tamper test
    ts = time.perf_counter()
    tamper_res = asdict(simulate_tamper_attack(key_bits=512))
    steps.append(
        {
            "id": "ATK-04",
            "name": "密文 1-bit 篡改测试",
            "elapsed_ms": round((time.perf_counter() - ts) * 1000.0, 2),
            "result": tamper_res,
        }
    )

    # 4. Replay test
    ts = time.perf_counter()
    replay_res = asdict(simulate_replay_attack(enable_replay_guard=replay_guard_enabled, key_bits=512))
    steps.append(
        {
            "id": "ATK-05",
            "name": "合法密文数据包重放测试",
            "elapsed_ms": round((time.perf_counter() - ts) * 1000.0, 2),
            "result": replay_res,
        }
    )

    # 5. Benchmark
    ts = time.perf_counter()
    bench_rows = run_crypto_benchmark(key_bits_list=[512, 1024], payload_bytes=1024)
    steps.append(
        {
            "id": "BENCH",
            "name": "性能基准测试 (512/1024 bit)",
            "elapsed_ms": round((time.perf_counter() - ts) * 1000.0, 2),
            "result": {"results": bench_rows},
        }
    )

    score = _compute_score(target_key_bits, ca_enabled, replay_guard_enabled)
    grade = "A (安全达标)" if score >= 90 else "B (基本安全)" if score >= 70 else "D (存在高危漏洞)"

    lines = [
        "# CipherLink 加密通信信道安全审计与破解分析报告",
        "",
        f"- **综合安全评分**：`{score} / 100`（评级：**{grade}**）",
        f"- **待测信道配置**：RSA 模数 `{target_key_bits} bit` ｜ CA 证书验签 `{'开启' if ca_enabled else '关闭'}` ｜ 防重放守卫 `{'开启' if replay_guard_enabled else '关闭'}`",
        "",
        "## 1. 攻防测试结果汇总",
        "",
        "| 编号 | 测试项目 | 结果状态 | 核心分析 |",
        "| :--- | :--- | :--- | :--- |",
    ]

    findings: List[str] = []
    recommendations: List[str] = []

    cracked = bool(rsa_res["succeeded"])
    lines.append(
        f"| {rsa_res['attack_id']} | RSA 模数分解 ({target_key_bits} bit) | "
        f"{'🔴 破解成功' if cracked else '🟢 破解失败 (安全)'} | "
        + (
            f"{target_key_bits}-bit 模数在 {rsa_res['elapsed_ms']} ms 内被分解，私钥与明文完全还原"
            if cracked
            else f"{target_key_bits}-bit 模数在 {rsa_res['elapsed_ms']} ms 内未能分解，大整数分解难题保障了机密性"
        )
        + " |"
    )
    if cracked:
        findings.append(f"**[严重] RSA 模数过短 ({target_key_bits} bit)**：Pollard's rho 在毫秒级内完成质因数分解并恢复私钥。")
        recommendations.append("将 RSA 模数提升至 **>= 1024 bit（生产推荐 2048 bit）**，并启用 PKCS#1 v1.5 / OAEP 随机填充。")

    mitm_breached = bool(mitm_res["attack_succeeded"])
    lines.append(
        f"| ATK-03 | 中间人攻击 (MITM) | "
        f"{'🔴 攻击成功' if mitm_breached else '🟢 防御成功'} | {mitm_res['details']} |"
    )
    if mitm_breached:
        findings.append("**[严重] 公钥身份未认证**：关闭 CA 证书校验后，攻击者成功替换公钥并窃取明文。")
        recommendations.append("强制开启 **Root CA 数字证书验签与 CRL 吊销检查**，确保公钥与身份绑定。")

    lines.append(
        f"| ATK-04 | 密文 1-bit 篡改 | "
        f"{'🔴 绕过校验' if tamper_res['attack_succeeded'] else '🟢 防御成功'} | {tamper_res['details']} |"
    )

    replay_breached = bool(replay_res["attack_succeeded"])
    lines.append(
        f"| ATK-05 | 数据包重放攻击 | "
        f"{'🔴 攻击成功' if replay_breached else '🟢 防御成功'} | {replay_res['details']} |"
    )
    if replay_breached:
        findings.append("**[高危] 缺少防重放机制**：攻击者可直接重发截获的合法加密数据包欺骗接收端。")
        recommendations.append("在签名载荷中强制嵌入 **Timestamp + 随机 Nonce**，并由接收端开启 `ReplayGuard` 去重。")

    bench_summary = "；".join(
        f"{r['key_bits']}b CRT 解密加速 {r['crt_speedup']}x（混合加密解密 {r['hybrid_decrypt_ms']}ms）"
        for r in bench_rows
    )
    lines.append(f"| BENCH | 密码学性能基准 (1KB) | 📊 完成 | {bench_summary} |")

    lines.append("")
    lines.append("## 2. 发现的不足与风险原因")
    if findings:
        for item in findings:
            lines.append(f"- {item}")
    else:
        lines.append("- 当前配置通过了全部 4 项密码学及协议攻防测试，机密性、完整性、来源认证与防重放均有效。")

    lines.append("")
    lines.append("## 3. 未来改进方向")
    if recommendations:
        for rec in recommendations:
            lines.append(f"- {rec}")
    lines.append("- 针对大文件或高吞吐长消息，优先采用 **RSA 密钥封装 + AES-256-GCM 混合加密** 模式以降低计算开销。")
    lines.append("- 进一步引入 **OAEP 填充** 与 **前向保密（ECDHE 临时密钥协商）**，防止长期私钥泄露影响历史密文。")

    return {
        "score": score,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "steps": steps,
        "report_markdown": "\n".join(lines),
    }
