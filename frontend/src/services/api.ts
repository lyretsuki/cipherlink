import type {
  BenchmarkRow,
  CAInfo,
  CRLRecord,
  DigitalCertificate,
  ProtocolAttackResult,
  RSACrackResult,
  RSAPrivateKey,
  RSAPublicKey,
  SealedPacket,
  SecurityAuditResponse,
} from "../types";

const API_BASE = "/api";

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...(options?.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<Record<string, unknown>>("/health"),
  caInfo: () => request<CAInfo>("/ca/info"),
  listCerts: () => request<DigitalCertificate[]>("/ca/certificates"),
  listCrl: () => request<CRLRecord[]>("/ca/crl"),
  issueCert: (body: {
    subject_id: string;
    display_name: string;
    role: "user" | "service";
    public_key: RSAPublicKey;
    validity_days?: number;
  }) => request<DigitalCertificate>("/ca/issue", { method: "POST", body: JSON.stringify(body) }),
  revokeCert: (serial_number: string, reason = "key_compromise") =>
    request<CRLRecord>("/ca/revoke", {
      method: "POST",
      body: JSON.stringify({ serial_number, reason }),
    }),
  keygen: (key_bits: number) =>
    request<{ public_key: RSAPublicKey; private_key: RSAPrivateKey; keygen_ms: number }>(
      "/crypto/keygen",
      { method: "POST", body: JSON.stringify({ key_bits }) }
    ),
  sealPacket: (body: {
    sender_id: string;
    receiver_id: string;
    sender_cert_serial: string;
    plaintext: string;
    sender_private_key: RSAPrivateKey;
    receiver_certificate: DigitalCertificate;
    crypto_mode: "RSA_CHUNKED" | "HYBRID_RSA_AES";
    padding: "PKCS1_V1_5" | "NONE";
    verify_receiver_cert: boolean;
  }) =>
    request<{ packet: SealedPacket; metrics: Record<string, unknown> }>("/crypto/seal", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  openPacket: (body: {
    packet: SealedPacket;
    receiver_private_key: RSAPrivateKey;
    sender_certificate: DigitalCertificate;
    verify_sender_cert: boolean;
    enforce_replay_guard: boolean;
  }) =>
    request<{
      ok: boolean;
      plaintext?: string;
      error?: string;
      cert_check?: Record<string, unknown>;
      signature_ok: boolean;
      replay_ok: boolean;
      decrypt_ms?: number;
      verify_ms?: number;
    }>("/crypto/open", { method: "POST", body: JSON.stringify(body) }),
  relaySend: (packet: SealedPacket) =>
    request<{ relayed: boolean; msg_id: string }>("/relay/send", {
      method: "POST",
      body: JSON.stringify({ packet }),
    }),
  clearRelay: () => request<{ cleared: boolean }>("/relay/packets", { method: "DELETE" }),
  attackRsaCrack: (body: {
    key_bits: number;
    method: "pollard_rho" | "fermat";
    timeout_sec: number;
    sample_plaintext?: string;
  }) =>
    request<RSACrackResult>("/attacks/rsa-crack", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  attackMitm: (enable_ca_verification: boolean) =>
    request<ProtocolAttackResult>("/attacks/mitm", {
      method: "POST",
      body: JSON.stringify({ enable_ca_verification }),
    }),
  attackTamper: () =>
    request<ProtocolAttackResult>("/attacks/tamper", {
      method: "POST",
      body: JSON.stringify({}),
    }),
  attackReplay: (enable_replay_guard: boolean) =>
    request<ProtocolAttackResult>("/attacks/replay", {
      method: "POST",
      body: JSON.stringify({ enable_replay_guard }),
    }),
  benchmark: (key_bits_list: number[] = [512, 1024], payload_bytes = 1024) =>
    request<{ results: BenchmarkRow[] }>("/attacks/benchmark", {
      method: "POST",
      body: JSON.stringify({ key_bits_list, payload_bytes }),
    }),
  securityAudit: (body: {
    target_key_bits: number;
    ca_enabled: boolean;
    replay_guard_enabled: boolean;
  }) =>
    request<SecurityAuditResponse>("/attacks/audit", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};
