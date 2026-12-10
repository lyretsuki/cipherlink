export interface RSAPublicKey {
  algorithm: string;
  key_bits: number;
  n: string;
  e: number;
}

export interface RSAPrivateKey extends RSAPublicKey {
  d: string;
  p: string;
  q: string;
  dp: string;
  dq: string;
  qinv: string;
}

export interface DigitalCertificate {
  version: string;
  serial_number: string;
  subject: {
    id: string;
    display_name: string;
    role: "user" | "service" | "ca";
  };
  issuer: string;
  public_key: RSAPublicKey;
  valid_from: string;
  valid_to: string;
  ca_signature: string;
  revoked?: boolean;
}

export interface CRLRecord {
  serial_number: string;
  revoked_at: string;
  reason: string;
}

export interface CAInfo {
  issuer_name: string;
  public_key: RSAPublicKey;
  fingerprint: string;
  issued_count: number;
  revoked_count: number;
}

export interface LocalNodeIdentity {
  id: string;
  displayName: string;
  role: "user" | "service";
  keyBits: number;
  publicKey: RSAPublicKey;
  privateKey: RSAPrivateKey;
  certificate: DigitalCertificate;
}

export interface SealedPacket {
  msg_id: string;
  sender_id: string;
  receiver_id: string;
  sender_cert_serial: string;
  receiver_cert_serial: string;
  crypto_mode: "RSA_CHUNKED" | "HYBRID_RSA_AES";
  key_bits: number;
  padding: "PKCS1_V1_5" | "NONE";
  timestamp: number;
  nonce: string;
  plaintext_bytes: number;
  plaintext_bits: number;
  payload_sha256: string;
  ciphertext_chunks: string[];
  hybrid_bundle?: {
    encrypted_key_chunks: string[];
    aes_nonce: string;
    aes_ciphertext: string;
  } | null;
  signature: string;
}

export interface ChatTimelineItem {
  id: string;
  packet: SealedPacket;
  plaintext?: string;
  status: "verified" | "tampered" | "replay_blocked" | "cert_rejected" | "error";
  error?: string;
  metrics?: {
    sign_ms?: number;
    encrypt_ms?: number;
    decrypt_ms?: number;
    verify_ms?: number;
    chunk_count?: number;
  };
  certCheck?: Record<string, unknown>;
  signatureOk?: boolean;
  replayOk?: boolean;
  tamperedInTransit?: boolean;
  replayed?: boolean;
  receivedAt: string;
}

export interface RSACrackResult {
  attack_id: string;
  method: string;
  key_bits: number;
  succeeded: boolean;
  elapsed_ms: number;
  recovered_p?: string | null;
  recovered_q?: string | null;
  recovered_d?: string | null;
  recovered_plaintext?: string | null;
  analysis: string;
}

export interface ProtocolAttackResult {
  attack_id: string;
  attack_name: string;
  defense_enabled: boolean;
  attack_succeeded: boolean;
  intercepted_plaintext: string;
  details: string;
  recommendation: string;
}

export interface BenchmarkRow {
  key_bits: number;
  payload_bytes: number;
  rsa_chunk_count: number;
  keygen_ms: number;
  rsa_chunked_encrypt_ms: number;
  rsa_chunked_decrypt_crt_ms: number;
  rsa_chunked_decrypt_nocrt_ms: number;
  crt_speedup: number;
  hybrid_encrypt_ms: number;
  hybrid_decrypt_ms: number;
}

export interface SecurityAuditResponse {
  score: number;
  elapsed_ms: number;
  steps: Array<{
    id: string;
    name: string;
    elapsed_ms: number;
    result: Record<string, unknown>;
  }>;
  report_markdown: string;
}
