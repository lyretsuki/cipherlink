import React, { useState } from "react";
import { Award, Ban, PlusCircle, ShieldCheck, KeyRound } from "lucide-react";
import type { CAInfo, CRLRecord, DigitalCertificate, LocalNodeIdentity } from "../types";
import { api } from "../services/api";

interface Props {
  caInfo: CAInfo | null;
  certs: DigitalCertificate[];
  crl: CRLRecord[];
  onNodeCreated: (node: LocalNodeIdentity) => void;
  onRefreshCA: () => Promise<void>;
}

export const CADashboard: React.FC<Props> = ({
  caInfo,
  certs,
  crl,
  onNodeCreated,
  onRefreshCA,
}) => {
  const [subjectId, setSubjectId] = useState("charlie");
  const [displayName, setDisplayName] = useState("Charlie");
  const [role, setRole] = useState<"user" | "service">("user");
  const [keyBits, setKeyBits] = useState<number>(1024);
  const [busy, setBusy] = useState(false);
  const [selectedCert, setSelectedCert] = useState<DigitalCertificate | null>(null);

  const handleRegisterAndIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subjectId.trim() || !displayName.trim()) return;
    setBusy(true);
    try {
      const keys = await api.keygen(keyBits);
      const cert = await api.issueCert({
        subject_id: subjectId.trim(),
        display_name: displayName.trim(),
        role,
        public_key: keys.public_key,
      });
      onNodeCreated({
        id: subjectId.trim(),
        displayName: displayName.trim(),
        role,
        keyBits,
        publicKey: keys.public_key,
        privateKey: keys.private_key,
        certificate: cert,
      });
      setSelectedCert(cert);
      await onRefreshCA();
      setSubjectId(`node-${Math.floor(Math.random() * 900 + 100)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async (serial: string) => {
    await api.revokeCert(serial, "key_compromise");
    await onRefreshCA();
  };

  return (
    <div className="space-y-4">
      {/* Root CA Summary */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 md:col-span-2">
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-semibold uppercase tracking-wider">
            <Award className="w-4 h-4" /> Root Certificate Authority
          </div>
          <div className="text-lg font-bold text-slate-100 mt-1">{caInfo?.issuer_name || "..."}</div>
          <div className="text-xs font-mono text-slate-400 mt-1">
            指纹: <span className="text-amber-300">{caInfo?.fingerprint || "..."}</span> ({caInfo?.public_key.key_bits || 1024}-bit RSA)
          </div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
          <div className="text-xs text-slate-400">已签发证书总数</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1 font-mono">{certs.length}</div>
        </div>
        <div className="p-4 rounded-xl bg-slate-900/70 border border-slate-800">
          <div className="text-xs text-slate-400">CRL 已吊销证书</div>
          <div className="text-2xl font-bold text-rose-400 mt-1 font-mono">{crl.length}</div>
        </div>
      </div>

      {/* Register + Issue Form */}
      <form
        onSubmit={handleRegisterAndIssue}
        className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-wrap items-end gap-3"
      >
        <div>
          <label className="block text-xs text-slate-400 mb-1">节点 ID (Subject ID)</label>
          <input
            value={subjectId}
            onChange={(e) => setSubjectId(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-100"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">显示名称</label>
          <input
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-100"
          />
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">角色</label>
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as "user" | "service")}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-slate-100"
          >
            <option value="user">普通用户 (user)</option>
            <option value="service">服务端节点 (service)</option>
          </select>
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">RSA 模数位数</label>
          <select
            value={keyBits}
            onChange={(e) => setKeyBits(Number(e.target.value))}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm text-cyan-300 font-mono"
          >
            <option value={48}>48 bit (弱密钥演示)</option>
            <option value={512}>512 bit</option>
            <option value={1024}>1024 bit (推荐)</option>
          </select>
        </div>
        <button
          type="submit"
          disabled={busy}
          className="px-4 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm flex items-center gap-1.5"
        >
          <PlusCircle className="w-4 h-4" />
          {busy ? "生成密钥并签发中..." : "生成密钥对 & 签发证书"}
        </button>
      </form>

      {/* Certificates Table + JSON Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            已签发数字证书目录
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-950/70 text-slate-400">
                <tr>
                  <th className="px-3 py-2">序列号</th>
                  <th className="px-3 py-2">主体</th>
                  <th className="px-3 py-2">位数</th>
                  <th className="px-3 py-2">状态</th>
                  <th className="px-3 py-2 text-right">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {certs.map((c) => (
                  <tr
                    key={c.serial_number}
                    onClick={() => setSelectedCert(c)}
                    className="hover:bg-slate-800/50 cursor-pointer"
                  >
                    <td className="px-3 py-2 font-mono text-cyan-300">{c.serial_number}</td>
                    <td className="px-3 py-2">
                      <span className="font-medium text-slate-100">{c.subject.display_name}</span>
                      <span className="ml-1.5 text-slate-500 font-mono">({c.subject.id})</span>
                    </td>
                    <td className="px-3 py-2 font-mono">{c.public_key.key_bits}b</td>
                    <td className="px-3 py-2">
                      {c.revoked ? (
                        <span className="px-2 py-0.5 rounded-full bg-rose-500/15 text-rose-300">
                          REVOKED (CRL)
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">
                          VALID
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {!c.revoked && (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRevoke(c.serial_number);
                          }}
                          className="text-rose-400 hover:text-rose-300 inline-flex items-center gap-1"
                        >
                          <Ban className="w-3.5 h-3.5" /> 吊销
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-amber-400" />
            类 X.509 证书详情 (JSON)
          </div>
          <pre className="p-3 text-[11px] font-mono text-slate-300 overflow-auto max-h-96 bg-slate-950/60 flex-1">
            {selectedCert
              ? JSON.stringify(selectedCert, null, 2)
              : "点击左侧任意证书查看完整 JSON 结构与 Root CA 签名..."}
          </pre>
        </div>
      </div>
    </div>
  );
};
