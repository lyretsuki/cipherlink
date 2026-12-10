import React, { useState } from "react";
import { Flame, ShieldCheck, ShieldAlert, Gauge, Play, FileText, Copy, Check } from "lucide-react";
import type {
  BenchmarkRow,
  ProtocolAttackResult,
  RSACrackResult,
  SecurityAuditResponse,
} from "../types";
import { api } from "../services/api";

export const RedTeamLab: React.FC = () => {
  const [loadingKey, setLoadingKey] = useState<string | null>(null);
  const [crackWeak, setCrackWeak] = useState<RSACrackResult | null>(null);
  const [crackStrong, setCrackStrong] = useState<RSACrackResult | null>(null);
  const [mitmRes, setMitmRes] = useState<ProtocolAttackResult | null>(null);
  const [tamperRes, setTamperRes] = useState<ProtocolAttackResult | null>(null);
  const [replayRes, setReplayRes] = useState<ProtocolAttackResult | null>(null);
  const [mitmCaEnabled, setMitmCaEnabled] = useState(true);
  const [replayGuardEnabled, setReplayGuardEnabled] = useState(true);
  const [benchRows, setBenchRows] = useState<BenchmarkRow[]>([]);

  // Pure deterministic full security audit state
  const [auditBits, setAuditBits] = useState<number>(48);
  const [auditCa, setAuditCa] = useState<boolean>(false);
  const [auditReplay, setAuditReplay] = useState<boolean>(false);
  const [auditResult, setAuditResult] = useState<SecurityAuditResponse | null>(null);
  const [copied, setCopied] = useState(false);

  const runSecurityAudit = async () => {
    setLoadingKey("security_audit");
    try {
      const res = await api.securityAudit({
        target_key_bits: auditBits,
        ca_enabled: auditCa,
        replay_guard_enabled: auditReplay,
      });
      setAuditResult(res);
    } finally {
      setLoadingKey(null);
    }
  };

  const handleCopyReport = () => {
    if (!auditResult) return;
    navigator.clipboard.writeText(auditResult.report_markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const runWeakCrack = async () => {
    setLoadingKey("atk01");
    try {
      setCrackWeak(
        await api.attackRsaCrack({ key_bits: 48, method: "pollard_rho", timeout_sec: 3.0 })
      );
    } finally {
      setLoadingKey(null);
    }
  };

  const runStrongCrack = async () => {
    setLoadingKey("atk02");
    try {
      setCrackStrong(
        await api.attackRsaCrack({ key_bits: 1024, method: "pollard_rho", timeout_sec: 0.8 })
      );
    } finally {
      setLoadingKey(null);
    }
  };

  const runMitm = async (caOn: boolean) => {
    setMitmCaEnabled(caOn);
    setLoadingKey("atk03");
    try {
      setMitmRes(await api.attackMitm(caOn));
    } finally {
      setLoadingKey(null);
    }
  };

  const runTamper = async () => {
    setLoadingKey("atk04");
    try {
      setTamperRes(await api.attackTamper());
    } finally {
      setLoadingKey(null);
    }
  };

  const runReplay = async (guardOn: boolean) => {
    setReplayGuardEnabled(guardOn);
    setLoadingKey("atk05");
    try {
      setReplayRes(await api.attackReplay(guardOn));
    } finally {
      setLoadingKey(null);
    }
  };

  const runAll = async () => {
    await runWeakCrack();
    await runStrongCrack();
    await runMitm(mitmCaEnabled);
    await runTamper();
    await runReplay(replayGuardEnabled);
  };

  const runBench = async () => {
    setLoadingKey("bench");
    try {
      const res = await api.benchmark([512, 1024], 1024);
      setBenchRows(res.results);
    } finally {
      setLoadingKey(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Pure Deterministic Full Security Audit Panel */}
      <div className="p-4 rounded-xl bg-gradient-to-br from-slate-900 via-slate-900 to-cyan-950/30 border border-cyan-500/30 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
              <FileText className="w-5 h-5 text-cyan-400" />
              一键全项安全审计与 Markdown 报告生成
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              选择目标信道配置后，自动化引擎将依次执行 RSA 分解、MITM、1-bit 篡改、重放攻击与性能压测，生成可直接复制进实验报告的 Markdown 分析报告。
            </p>
          </div>
          <button
            onClick={runSecurityAudit}
            disabled={loadingKey !== null}
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs flex items-center gap-1.5"
          >
            <FileText className="w-4 h-4" />
            {loadingKey === "security_audit" ? "全项攻防检测中..." : "生成安全审计报告"}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs bg-slate-950/60 p-3 rounded-lg border border-slate-800">
          <div className="flex items-center gap-2">
            <span className="text-slate-400">目标模数:</span>
            <select
              value={auditBits}
              onChange={(e) => setAuditBits(Number(e.target.value))}
              className="bg-slate-900 border border-slate-700 rounded px-2 py-1 font-mono text-cyan-300"
            >
              <option value={48}>48 bit (弱密钥)</option>
              <option value={512}>512 bit (过渡)</option>
              <option value={1024}>1024 bit (安全)</option>
            </select>
          </div>
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={auditCa}
              onChange={(e) => setAuditCa(e.target.checked)}
              className="accent-cyan-400"
            />
            CA 证书验签
          </label>
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={auditReplay}
              onChange={(e) => setAuditReplay(e.target.checked)}
              className="accent-cyan-400"
            />
            防重放 (Nonce)
          </label>
        </div>

        {auditResult && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="lg:col-span-5 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">检测步骤耗时轨迹</span>
                <span className="font-mono text-slate-400">总耗时 {auditResult.elapsed_ms} ms</span>
              </div>
              <div className="space-y-1.5 max-h-72 overflow-y-auto">
                {auditResult.steps.map((step, i) => (
                  <div
                    key={i}
                    className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 text-xs font-mono"
                  >
                    <div className="flex items-center justify-between text-cyan-300">
                      <span>
                        #{i + 1} [{step.id}] {step.name}
                      </span>
                      <span className="text-slate-500">{step.elapsed_ms} ms</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="lg:col-span-7 flex flex-col rounded-lg border border-slate-800 bg-slate-950/80 overflow-hidden">
              <div className="px-3 py-2 border-b border-slate-800 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-slate-200">安全审计与破解分析报告 (Markdown)</span>
                  <span
                    className={`px-2 py-0.5 rounded-full font-mono font-bold ${
                      auditResult.score >= 90
                        ? "bg-emerald-500/15 text-emerald-300"
                        : auditResult.score >= 70
                        ? "bg-amber-500/15 text-amber-300"
                        : "bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    Score: {auditResult.score}/100
                  </span>
                </div>
                <button
                  onClick={handleCopyReport}
                  className="text-slate-400 hover:text-white flex items-center gap-1"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? "已复制" : "复制报告"}
                </button>
              </div>
              <pre className="p-3 text-xs text-slate-200 whitespace-pre-wrap font-mono overflow-y-auto max-h-72 leading-relaxed">
                {auditResult.report_markdown}
              </pre>
            </div>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-xl bg-slate-900/70 border border-slate-800">
        <div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Flame className="w-5 h-5 text-rose-400" />
            红队攻防演练台（ATK-01 ~ ATK-05 破解成败对照）
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            直接对应课程实验“加密通信破解方案测试与成败分析”，支持实时切换安全开关对比攻防效果。
          </p>
        </div>
        <button
          onClick={runAll}
          disabled={loadingKey !== null}
          className="px-4 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-50 text-white font-semibold text-xs flex items-center gap-1.5"
        >
          <Play className="w-3.5 h-3.5" />
          一键运行全部 5 组攻防实验
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* ATK-01 */}
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <span className="text-xs font-mono text-rose-400">ATK-01 · 弱模数分解</span>
              <h3 className="text-sm font-semibold">48-bit RSA Pollard&apos;s rho 秒破</h3>
            </div>
            <button
              onClick={runWeakCrack}
              disabled={loadingKey !== null}
              className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              {loadingKey === "atk01" ? "分解中..." : "执行破解"}
            </button>
          </div>
          {crackWeak && (
            <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-500/30 text-xs space-y-1">
              <div className="flex items-center justify-between font-semibold text-rose-300">
                <span className="flex items-center gap-1">
                  <ShieldAlert className="w-4 h-4" /> 破解成功 (CRACKED)
                </span>
                <span className="font-mono">{crackWeak.elapsed_ms} ms</span>
              </div>
              <div className="font-mono text-slate-300">
                还原明文: &ldquo;{crackWeak.recovered_plaintext}&rdquo;
              </div>
              <div className="font-mono text-[11px] text-slate-400 break-all">
                p={crackWeak.recovered_p} · q={crackWeak.recovered_q}
              </div>
              <p className="text-slate-300 pt-1">{crackWeak.analysis}</p>
            </div>
          )}
        </div>

        {/* ATK-02 */}
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <span className="text-xs font-mono text-emerald-400">ATK-02 · 强模数抗分解</span>
              <h3 className="text-sm font-semibold">1024-bit RSA 分解超时对照</h3>
            </div>
            <button
              onClick={runStrongCrack}
              disabled={loadingKey !== null}
              className="px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              {loadingKey === "atk02" ? "尝试中..." : "执行测试"}
            </button>
          </div>
          {crackStrong && (
            <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-500/30 text-xs space-y-1">
              <div className="flex items-center justify-between font-semibold text-emerald-300">
                <span className="flex items-center gap-1">
                  <ShieldCheck className="w-4 h-4" /> 破解失败 (SAFE / TIMEOUT)
                </span>
                <span className="font-mono">{crackStrong.elapsed_ms} ms</span>
              </div>
              <p className="text-slate-300 pt-1">{crackStrong.analysis}</p>
            </div>
          )}
        </div>

        {/* ATK-03 */}
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <span className="text-xs font-mono text-cyan-400">ATK-03 · 中间人公钥替换</span>
              <h3 className="text-sm font-semibold">MITM 攻击（CA 校验开关对照）</h3>
            </div>
            <div className="flex gap-1.5">
              <button
                onClick={() => runMitm(false)}
                disabled={loadingKey !== null}
                className="px-2.5 py-1 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-xs"
              >
                关闭 CA
              </button>
              <button
                onClick={() => runMitm(true)}
                disabled={loadingKey !== null}
                className="px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-xs"
              >
                开启 CA
              </button>
            </div>
          </div>
          {mitmRes && (
            <div
              className={`p-3 rounded-lg border text-xs space-y-1 ${
                mitmRes.attack_succeeded
                  ? "bg-rose-950/40 border-rose-500/30"
                  : "bg-emerald-950/40 border-emerald-500/30"
              }`}
            >
              <div className="font-semibold">
                {mitmRes.attack_succeeded ? "⚠️ 攻击成功：明文被 Eve 窃取" : "✅ 防御成功：伪造证书已被 CA 拦截"}
              </div>
              {mitmRes.intercepted_plaintext && (
                <div className="font-mono text-rose-200">窃取明文: {mitmRes.intercepted_plaintext}</div>
              )}
              <p className="text-slate-300">{mitmRes.details}</p>
            </div>
          )}
        </div>

        {/* ATK-04 & ATK-05 */}
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <span className="text-xs font-mono text-amber-400">ATK-04 &amp; ATK-05 · 完整性与防重放</span>
              <h3 className="text-sm font-semibold">密文 1-bit 篡改 / 数据包重放</h3>
            </div>
            <div className="flex gap-1.5">
              <button
                onClick={runTamper}
                disabled={loadingKey !== null}
                className="px-2.5 py-1 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-xs"
              >
                测篡改
              </button>
              <button
                onClick={() => runReplay(false)}
                disabled={loadingKey !== null}
                className="px-2.5 py-1 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 text-xs"
              >
                重放(无防)
              </button>
              <button
                onClick={() => runReplay(true)}
                disabled={loadingKey !== null}
                className="px-2.5 py-1 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-xs"
              >
                重放(开启)
              </button>
            </div>
          </div>
          {tamperRes && (
            <div className="p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-500/30 text-xs">
              <div className="font-semibold text-emerald-300">[ATK-04] 密文 1-bit 篡改已被拦截</div>
              <p className="text-slate-300 mt-0.5">{tamperRes.details}</p>
            </div>
          )}
          {replayRes && (
            <div
              className={`p-2.5 rounded-lg border text-xs ${
                replayRes.attack_succeeded
                  ? "bg-rose-950/40 border-rose-500/30"
                  : "bg-emerald-950/40 border-emerald-500/30"
              }`}
            >
              <div className="font-semibold">
                [ATK-05] {replayRes.attack_succeeded ? "⚠️ 重放攻击成功（未开启 Nonce 校验）" : "✅ 重放攻击被 ReplayGuard 拦截"}
              </div>
              <p className="text-slate-300 mt-0.5">{replayRes.details}</p>
            </div>
          )}
        </div>
      </div>

      {/* Benchmark Section */}
      <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Gauge className="w-5 h-5 text-cyan-400" />
            <div>
              <h3 className="text-sm font-semibold">密码学性能 Benchmark（1KB 载荷）</h3>
              <p className="text-xs text-slate-400">
                对比 512 / 1024 bit 下的密钥生成、CRT 解密加速比及纯 RSA 分块 vs 混合加密耗时
              </p>
            </div>
          </div>
          <button
            onClick={runBench}
            disabled={loadingKey !== null}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
          >
            {loadingKey === "bench" ? "压测运行中..." : "运行性能压测"}
          </button>
        </div>

        {benchRows.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left font-mono">
              <thead className="bg-slate-950/70 text-slate-400">
                <tr>
                  <th className="px-3 py-2">模数</th>
                  <th className="px-3 py-2">分块数</th>
                  <th className="px-3 py-2">密钥生成</th>
                  <th className="px-3 py-2">RSA 加密</th>
                  <th className="px-3 py-2">RSA 解密(CRT)</th>
                  <th className="px-3 py-2">RSA 解密(无CRT)</th>
                  <th className="px-3 py-2">CRT 加速比</th>
                  <th className="px-3 py-2">混合加密 / 解密</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {benchRows.map((r) => (
                  <tr key={r.key_bits}>
                    <td className="px-3 py-2 text-cyan-300">{r.key_bits} bit</td>
                    <td className="px-3 py-2">{r.rsa_chunk_count}</td>
                    <td className="px-3 py-2">{r.keygen_ms} ms</td>
                    <td className="px-3 py-2">{r.rsa_chunked_encrypt_ms} ms</td>
                    <td className="px-3 py-2 text-emerald-400">{r.rsa_chunked_decrypt_crt_ms} ms</td>
                    <td className="px-3 py-2 text-slate-400">{r.rsa_chunked_decrypt_nocrt_ms} ms</td>
                    <td className="px-3 py-2 text-amber-300 font-semibold">{r.crt_speedup}x</td>
                    <td className="px-3 py-2 text-indigo-300">
                      {r.hybrid_encrypt_ms} / {r.hybrid_decrypt_ms} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
