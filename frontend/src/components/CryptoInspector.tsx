import React from "react";
import { CheckCircle2, Lock, ShieldAlert, FileKey2, Clock } from "lucide-react";
import type { ChatTimelineItem } from "../types";

interface Props {
  item: ChatTimelineItem | null;
}

export const CryptoInspector: React.FC<Props> = ({ item }) => {
  if (!item) {
    return (
      <div className="h-full flex flex-col items-center justify-center text-slate-500 p-6 text-center border border-slate-800 rounded-xl bg-slate-900/60">
        <Lock className="w-10 h-10 mb-3 text-slate-600" />
        <p className="text-sm font-medium text-slate-300">密码学透视面板</p>
        <p className="text-xs mt-1 max-w-xs">
          发送或点击左侧任意一条消息，即可实时查看其证书验签结果、SHA-256 摘要、RSA 数字签名与分块密文。
        </p>
      </div>
    );
  }

  const { packet } = item;
  const isOk = item.status === "verified";

  return (
    <div className="h-full flex flex-col border border-slate-800 rounded-xl bg-slate-900/70 overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between bg-slate-900">
        <div className="flex items-center gap-2">
          <FileKey2 className="w-4 h-4 text-cyan-400" />
          <span className="text-sm font-semibold text-slate-100">密码学透视面板</span>
        </div>
        <span
          className={`text-xs px-2 py-0.5 rounded-full font-medium ${
            isOk
              ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
              : "bg-rose-500/15 text-rose-300 border border-rose-500/30"
          }`}
        >
          {isOk ? "CIANR 校验通过" : "安全校验拦截"}
        </span>
      </div>

      <div className="p-4 overflow-y-auto space-y-4 text-xs">
        {item.error && (
          <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-500/40 text-rose-200 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold text-rose-300">拦截原因</p>
              <p className="mt-0.5 leading-relaxed">{item.error}</p>
            </div>
          </div>
        )}

        <div className="grid grid-cols-2 gap-2">
          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-slate-400">加密模式 / 填充</div>
            <div className="font-mono text-cyan-300 mt-1">
              {packet.crypto_mode} / {packet.padding}
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-slate-400">模数 / 明文长度</div>
            <div className="font-mono text-slate-100 mt-1">
              {packet.key_bits} bit ·{" "}
              <span className={packet.plaintext_bits > 1000 ? "text-emerald-400 font-semibold" : ""}>
                {packet.plaintext_bits} bit
              </span>
            </div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-slate-400">发送方证书序列号</div>
            <div className="font-mono text-slate-200 mt-1 truncate">{packet.sender_cert_serial}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-slate-400">防重放 Nonce</div>
            <div className="font-mono text-slate-200 mt-1 truncate">{packet.nonce}</div>
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800 space-y-1.5">
          <div className="text-slate-400 font-medium flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400" />
            安全属性检查
          </div>
          <div className="flex justify-between">
            <span className="text-slate-400">数字签名 (SHA-256 + RSA)</span>
            <span className={item.signatureOk ? "text-emerald-400 font-mono" : "text-rose-400 font-mono"}>
              {item.signatureOk ? "VALID" : "INVALID"}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-400">防重放 (Nonce + Timestamp)</span>
            <span className={item.replayOk ? "text-emerald-400 font-mono" : "text-rose-400 font-mono"}>
              {item.replayOk ? "FRESH" : "BLOCKED"}
            </span>
          </div>
          {item.metrics && (
            <div className="pt-1.5 mt-1.5 border-t border-slate-800 flex items-center gap-3 text-slate-400 font-mono">
              <Clock className="w-3.5 h-3.5 text-slate-500" />
              <span>加密 {item.metrics.encrypt_ms ?? "-"}ms</span>
              <span>解密 {item.metrics.decrypt_ms ?? "-"}ms</span>
              <span>验签 {item.metrics.verify_ms ?? "-"}ms</span>
            </div>
          )}
        </div>

        <div>
          <div className="text-slate-400 mb-1">SHA-256 载荷摘要</div>
          <div className="p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] break-all text-amber-300">
            {packet.payload_sha256}
          </div>
        </div>

        <div>
          <div className="text-slate-400 mb-1">RSA 数字签名 (Hex)</div>
          <div className="p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] break-all text-purple-300 max-h-20 overflow-y-auto">
            {packet.signature}
          </div>
        </div>

        <div>
          <div className="text-slate-400 mb-1">
            传输密文分块 ({packet.ciphertext_chunks.length} 块 — 中继服务端仅可见此密文)
          </div>
          <div className="space-y-1.5 max-h-44 overflow-y-auto">
            {packet.ciphertext_chunks.map((chunk, idx) => (
              <div
                key={idx}
                className="p-2 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] break-all text-cyan-300/90"
              >
                <span className="text-slate-500 mr-1.5">[Chunk #{idx + 1}]</span>
                {chunk}
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
