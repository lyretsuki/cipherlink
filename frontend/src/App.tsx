import React, { useEffect, useState } from "react";
import { Shield, MessageSquareLock, Award, Flame, Radio } from "lucide-react";
import type {
  CAInfo,
  CRLRecord,
  ChatTimelineItem,
  DigitalCertificate,
  LocalNodeIdentity,
} from "./types";
import { api } from "./services/api";
import { ChatWorkspace } from "./components/ChatWorkspace";
import { CADashboard } from "./components/CADashboard";
import { RedTeamLab } from "./components/RedTeamLab";

type TabId = "chat" | "ca" | "redteam";

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("chat");
  const [nodes, setNodes] = useState<LocalNodeIdentity[]>([]);
  const [caInfo, setCaInfo] = useState<CAInfo | null>(null);
  const [certs, setCerts] = useState<DigitalCertificate[]>([]);
  const [crl, setCrl] = useState<CRLRecord[]>([]);
  const [timeline, setTimeline] = useState<ChatTimelineItem[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);

  const refreshCA = async () => {
    const [info, certList, crlList] = await Promise.all([
      api.caInfo(),
      api.listCerts(),
      api.listCrl(),
    ]);
    setCaInfo(info);
    setCerts(certList);
    setCrl(crlList);
  };

  useEffect(() => {
    let ws: WebSocket | null = null;
    const init = async () => {
      try {
        setBootstrapping(true);
        const [aliceKeys, bobKeys] = await Promise.all([api.keygen(1024), api.keygen(1024)]);
        const [aliceCert, bobCert] = await Promise.all([
          api.issueCert({
            subject_id: "alice",
            display_name: "Alice",
            role: "user",
            public_key: aliceKeys.public_key,
          }),
          api.issueCert({
            subject_id: "bob",
            display_name: "Bob",
            role: "user",
            public_key: bobKeys.public_key,
          }),
        ]);

        setNodes([
          {
            id: "alice",
            displayName: "Alice",
            role: "user",
            keyBits: 1024,
            publicKey: aliceKeys.public_key,
            privateKey: aliceKeys.private_key,
            certificate: aliceCert,
          },
          {
            id: "bob",
            displayName: "Bob",
            role: "user",
            keyBits: 1024,
            publicKey: bobKeys.public_key,
            privateKey: bobKeys.private_key,
            certificate: bobCert,
          },
        ]);
        await refreshCA();

        const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
        ws = new WebSocket(`${proto}//${window.location.host}/ws/console`);
        ws.onopen = () => setWsConnected(true);
        ws.onclose = () => setWsConnected(false);
      } catch (err) {
        setBootError(err instanceof Error ? err.message : String(err));
      } finally {
        setBootstrapping(false);
      }
    };
    init();
    return () => {
      ws?.close();
    };
  }, []);

  const handleClearTimeline = async () => {
    await api.clearRelay();
    setTimeline([]);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Header */}
      <header className="border-b border-slate-800 bg-slate-900/80 backdrop-blur px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-base font-bold tracking-tight">CipherLink</h1>
            <p className="text-[11px] text-slate-400">
              端到端加密通信 · 自建 PKI/CA · 自主 RSA · 密码分析攻防平台
            </p>
          </div>
        </div>

        <nav className="flex items-center gap-1.5 bg-slate-950 p-1 rounded-xl border border-slate-800">
          <button
            onClick={() => setActiveTab("chat")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
              activeTab === "chat"
                ? "bg-cyan-500 text-slate-950 font-semibold"
                : "text-slate-300 hover:text-white"
            }`}
          >
            <MessageSquareLock className="w-4 h-4" />
            加密通信与透视
          </button>
          <button
            onClick={() => setActiveTab("ca")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
              activeTab === "ca"
                ? "bg-cyan-500 text-slate-950 font-semibold"
                : "text-slate-300 hover:text-white"
            }`}
          >
            <Award className="w-4 h-4" />
            CA 认证中心
          </button>
          <button
            onClick={() => setActiveTab("redteam")}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition ${
              activeTab === "redteam"
                ? "bg-cyan-500 text-slate-950 font-semibold"
                : "text-slate-300 hover:text-white"
            }`}
          >
            <Flame className="w-4 h-4" />
            红队攻防与压测
          </button>
        </nav>

        <div className="flex items-center gap-2 text-xs">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border font-mono ${
              wsConnected
                ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                : "bg-slate-800 text-slate-400 border-slate-700"
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            {wsConnected ? "WS Relay 在线" : "WS 连接中"}
          </span>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto p-4 md:p-6">
        {bootError && (
          <div className="p-4 rounded-xl bg-rose-950/60 border border-rose-500/40 text-rose-200 text-sm mb-4">
            后端连接失败：{bootError}（请确认 FastAPI 已在 8000 端口运行）
          </div>
        )}

        {bootstrapping ? (
          <div className="h-64 flex flex-col items-center justify-center text-slate-400 text-sm">
            <div className="w-6 h-6 border-2 border-cyan-400 border-t-transparent rounded-full animate-spin mb-3" />
            正在为 Alice 与 Bob 生成 1024-bit 自主 RSA 密钥对并向 Root CA 申请数字证书...
          </div>
        ) : (
          <>
            {activeTab === "chat" && (
              <ChatWorkspace
                nodes={nodes}
                timeline={timeline}
                onAddTimelineItem={(item) => setTimeline((prev) => [...prev, item])}
                onClearTimeline={handleClearTimeline}
              />
            )}
            {activeTab === "ca" && (
              <CADashboard
                caInfo={caInfo}
                certs={certs}
                crl={crl}
                onNodeCreated={(node) => setNodes((prev) => [...prev, node])}
                onRefreshCA={refreshCA}
              />
            )}
            {activeTab === "redteam" && <RedTeamLab />}
          </>
        )}
      </main>
    </div>
  );
}
