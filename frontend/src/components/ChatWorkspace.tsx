import React, { useState } from "react";
import {
  Send,
  ShieldCheck,
  ShieldAlert,
  Sparkles,
  RotateCcw,
  Zap,
  Trash2,
  ArrowRight,
} from "lucide-react";
import type { ChatTimelineItem, LocalNodeIdentity, SealedPacket } from "../types";
import { api } from "../services/api";
import { CryptoInspector } from "./CryptoInspector";

interface Props {
  nodes: LocalNodeIdentity[];
  timeline: ChatTimelineItem[];
  onAddTimelineItem: (item: ChatTimelineItem) => void;
  onClearTimeline: () => void;
}

const SAMPLE_LONG_MESSAGE =
  "[CipherLink 端到端加密长消息测试] 本消息专门用于验证《密码学及应用》课程实验要求：自主实现 RSA 算法对长度大于 1000 bit 的消息进行分块加密、数字签名与安全传输。" +
  "Alice 向 Bob 发送 2026 Q4 机密通信报文：通信双方先通过 Root CA 校验对方数字证书有效期与 CRL 吊销状态，确保私钥始终留存客户端、零知识中继节点无法窥探明文，并通过 SHA-256 摘要签名与 Nonce 防重放机制抵御中间人攻击与密文篡改。";

export const ChatWorkspace: React.FC<Props> = ({
  nodes,
  timeline,
  onAddTimelineItem,
  onClearTimeline,
}) => {
  const [senderId, setSenderId] = useState<string>(nodes[0]?.id || "alice");
  const [receiverId, setReceiverId] = useState<string>(nodes[1]?.id || "bob");
  const [cryptoMode, setCryptoMode] = useState<"RSA_CHUNKED" | "HYBRID_RSA_AES">("RSA_CHUNKED");
  const [padding, setPadding] = useState<"PKCS1_V1_5" | "NONE">("PKCS1_V1_5");
  const [verifyCert, setVerifyCert] = useState<boolean>(true);
  const [replayGuard, setReplayGuard] = useState<boolean>(true);
  const [message, setMessage] = useState<string>("");
  const [sending, setSending] = useState<boolean>(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const sender = nodes.find((n) => n.id === senderId) || nodes[0];
  const receiver = nodes.find((n) => n.id === receiverId) || nodes[1] || nodes[0];
  const selectedItem = timeline.find((t) => t.id === selectedId) || timeline[timeline.length - 1] || null;

  const byteLen = new TextEncoder().encode(message).length;
  const bitLen = byteLen * 8;

  const deliverAndOpen = async (
    packet: SealedPacket,
    senderNode: LocalNodeIdentity,
    receiverNode: LocalNodeIdentity,
    opts?: { tampered?: boolean; replayed?: boolean; signMs?: number; encryptMs?: number }
  ) => {
    await api.relaySend(packet);
    const opened = await api.openPacket({
      packet,
      receiver_private_key: receiverNode.privateKey,
      sender_certificate: senderNode.certificate,
      verify_sender_cert: verifyCert,
      enforce_replay_guard: replayGuard,
    });

    let status: ChatTimelineItem["status"] = "verified";
    if (!opened.ok) {
      if (opts?.tampered) status = "tampered";
      else if (opts?.replayed || opened.replay_ok === false) status = "replay_blocked";
      else if (opened.error?.toLowerCase().includes("certificate")) status = "cert_rejected";
      else status = "error";
    }

    const item: ChatTimelineItem = {
      id: `${packet.msg_id}-${Date.now()}`,
      packet,
      plaintext: opened.plaintext,
      status,
      error: opened.error,
      metrics: {
        sign_ms: opts?.signMs,
        encrypt_ms: opts?.encryptMs,
        decrypt_ms: opened.decrypt_ms,
        verify_ms: opened.verify_ms,
        chunk_count: packet.ciphertext_chunks.length,
      },
      certCheck: opened.cert_check,
      signatureOk: opened.signature_ok,
      replayOk: opened.replay_ok,
      tamperedInTransit: opts?.tampered,
      replayed: opts?.replayed,
      receivedAt: new Date().toLocaleTimeString(),
    };
    onAddTimelineItem(item);
    setSelectedId(item.id);
  };

  const handleSend = async () => {
    if (!message.trim() || !sender || !receiver) return;
    setSending(true);
    setBannerError(null);
    try {
      const sealed = await api.sealPacket({
        sender_id: sender.id,
        receiver_id: receiver.id,
        sender_cert_serial: sender.certificate.serial_number,
        plaintext: message,
        sender_private_key: sender.privateKey,
        receiver_certificate: receiver.certificate,
        crypto_mode: cryptoMode,
        padding,
        verify_receiver_cert: verifyCert,
      });

      await deliverAndOpen(sealed.packet, sender, receiver, {
        signMs: Number(sealed.metrics.sign_ms),
        encryptMs: Number(sealed.metrics.encrypt_ms),
      });
      setMessage("");
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setSending(false);
    }
  };

  const handleTamperResend = async (item: ChatTimelineItem) => {
    const sNode = nodes.find((n) => n.id === item.packet.sender_id);
    const rNode = nodes.find((n) => n.id === item.packet.receiver_id);
    if (!sNode || !rNode) return;

    // Flip 1 hex character in the first ciphertext chunk to simulate in-transit bit flip
    const orig = item.packet.ciphertext_chunks[0];
    const lastChar = orig.slice(-1);
    const flippedChar = lastChar === "f" ? "0" : "f";
    const tamperedPacket: SealedPacket = {
      ...item.packet,
      ciphertext_chunks: [orig.slice(0, -1) + flippedChar, ...item.packet.ciphertext_chunks.slice(1)],
    };
    await deliverAndOpen(tamperedPacket, sNode, rNode, { tampered: true });
  };

  const handleReplay = async (item: ChatTimelineItem) => {
    const sNode = nodes.find((n) => n.id === item.packet.sender_id);
    const rNode = nodes.find((n) => n.id === item.packet.receiver_id);
    if (!sNode || !rNode) return;
    await deliverAndOpen(item.packet, sNode, rNode, { replayed: true });
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 h-[calc(100vh-140px)] min-h-[600px]">
      {/* Left/Center: Encrypted Chat & Controls */}
      <div className="lg:col-span-7 flex flex-col border border-slate-800 rounded-xl bg-slate-900/60 overflow-hidden">
        {/* Top Config Bar */}
        <div className="p-3 border-b border-slate-800 bg-slate-900/90 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              value={sender?.id || ""}
              onChange={(e) => setSenderId(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100"
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  发送方: {n.displayName} ({n.keyBits}b)
                </option>
              ))}
            </select>
            <ArrowRight className="w-4 h-4 text-cyan-400" />
            <select
              value={receiver?.id || ""}
              onChange={(e) => setReceiverId(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-100"
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  接收方: {n.displayName} ({n.keyBits}b)
                </option>
              ))}
            </select>

            <select
              value={cryptoMode}
              onChange={(e) => setCryptoMode(e.target.value as "RSA_CHUNKED" | "HYBRID_RSA_AES")}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-cyan-300 ml-auto"
            >
              <option value="RSA_CHUNKED">纯自主 RSA 分块</option>
              <option value="HYBRID_RSA_AES">混合加密 (RSA+AES-GCM)</option>
            </select>

            <select
              value={padding}
              onChange={(e) => setPadding(e.target.value as "PKCS1_V1_5" | "NONE")}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2 py-1.5 text-slate-200"
            >
              <option value="PKCS1_V1_5">PKCS#1 v1.5</option>
              <option value="NONE">无填充 (NONE)</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300">
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={verifyCert}
                onChange={(e) => setVerifyCert(e.target.checked)}
                className="accent-cyan-400"
              />
              开启 CA 证书校验 (防 MITM / CRL)
            </label>
            <label className="flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={replayGuard}
                onChange={(e) => setReplayGuard(e.target.checked)}
                className="accent-cyan-400"
              />
              开启防重放 (Nonce + Timestamp)
            </label>
            <button
              onClick={onClearTimeline}
              className="ml-auto flex items-center gap-1 text-slate-400 hover:text-rose-300 transition"
            >
              <Trash2 className="w-3.5 h-3.5" />
              清空信道
            </button>
          </div>
        </div>

        {bannerError && (
          <div className="mx-3 mt-3 p-2.5 rounded-lg bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{bannerError}</span>
          </div>
        )}

        {/* Timeline */}
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {timeline.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-slate-500 text-center">
              <ShieldCheck className="w-10 h-10 mb-2 text-cyan-500/40" />
              <p className="text-sm text-slate-300">零知识加密信道已就绪</p>
              <p className="text-xs mt-1">点击下方「一键填充 &gt;1000 bit 长消息」快速测试自主 RSA 分块加密与签名</p>
            </div>
          ) : (
            timeline.map((item) => {
              const isSelected = selectedItem?.id === item.id;
              const isOk = item.status === "verified";
              return (
                <div
                  key={item.id}
                  onClick={() => setSelectedId(item.id)}
                  className={`p-3.5 rounded-xl border transition cursor-pointer ${
                    isSelected
                      ? "border-cyan-400/70 bg-slate-800/80"
                      : "border-slate-800 bg-slate-950/50 hover:border-slate-700"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-cyan-300">{item.packet.sender_id}</span>
                      <span className="text-slate-500">→</span>
                      <span className="font-semibold text-indigo-300">{item.packet.receiver_id}</span>
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                        {item.packet.plaintext_bits} bit · {item.packet.ciphertext_chunks.length} 块
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-medium ${
                          isOk
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-rose-500/15 text-rose-300"
                        }`}
                      >
                        {isOk
                          ? "已解密 & 验签通过"
                          : item.status === "tampered"
                          ? "篡改已被拦截"
                          : item.status === "replay_blocked"
                          ? "重放已被拦截"
                          : "安全校验拒绝"}
                      </span>
                      <span className="text-slate-500 font-mono">{item.receivedAt}</span>
                    </div>
                  </div>

                  {isOk ? (
                    <p className="text-sm text-slate-100 leading-relaxed whitespace-pre-wrap">
                      {item.plaintext}
                    </p>
                  ) : (
                    <p className="text-xs text-rose-300 font-mono bg-rose-950/40 p-2 rounded border border-rose-500/20">
                      [SECURITY ALERT] {item.error}
                    </p>
                  )}

                  {isOk && (
                    <div className="mt-2.5 pt-2 border-t border-slate-800/80 flex items-center gap-2">
                      <span className="text-[11px] text-slate-500">Eve 实时信道演练：</span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleTamperResend(item);
                        }}
                        className="text-[11px] px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/30 hover:bg-amber-500/20 flex items-center gap-1"
                      >
                        <Zap className="w-3 h-3" /> 篡改 1-bit 重发
                      </button>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleReplay(item);
                        }}
                        className="text-[11px] px-2 py-0.5 rounded bg-purple-500/10 text-purple-300 border border-purple-500/30 hover:bg-purple-500/20 flex items-center gap-1"
                      >
                        <RotateCcw className="w-3 h-3" /> 重放此数据包
                      </button>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Composer */}
        <div className="p-3 border-t border-slate-800 bg-slate-900">
          <div className="flex items-center justify-between mb-2">
            <button
              onClick={() => setMessage(SAMPLE_LONG_MESSAGE)}
              className="text-xs px-2.5 py-1 rounded-lg bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/20 flex items-center gap-1.5"
            >
              <Sparkles className="w-3.5 h-3.5" />
              一键填充 &gt;1000 bit 长消息
            </button>
            <span className="text-xs font-mono text-slate-400">
              当前长度:{" "}
              <span className={bitLen > 1000 ? "text-emerald-400 font-semibold" : "text-slate-300"}>
                {bitLen} bit ({byteLen} B)
              </span>
            </span>
          </div>
          <div className="flex gap-2">
            <textarea
              rows={2}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="输入要加密发送的消息（支持中文与 >1000 bit 长文本）..."
              className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-400 resize-none"
            />
            <button
              onClick={handleSend}
              disabled={sending || !message.trim()}
              className="px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 font-semibold text-sm flex items-center gap-1.5 transition"
            >
              <Send className="w-4 h-4" />
              {sending ? "加密中" : "加密发送"}
            </button>
          </div>
        </div>
      </div>

      {/* Right: Crypto Inspector */}
      <div className="lg:col-span-5 h-full">
        <CryptoInspector item={selectedItem} />
      </div>
    </div>
  );
};
