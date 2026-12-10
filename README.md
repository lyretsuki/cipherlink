# CipherLink — 基于自主 RSA 与 PKI 的端到端加密通信及红队攻防平台

**CipherLink** 是一个完全聚焦于现代密码学与零信任安全通信的端到端加密（E2EE）平台。项目从底层纯 Python 自主实现 RSA 非对称加密、轻量级 PKI/CA 数字证书体系、零知识 WebSocket 密文中继以及完整的红队攻防与性能压测套件。

---

## 核心特性

* **纯 Python 自主 RSA 引擎（零第三方 RSA 依赖）**
  * 手写 40 轮 Miller-Rabin 概率素性检测、迭代版扩展欧几里得模逆元、**CRT（中国剩余定理）解密加速（~3x 提速）**。
  * 支持 32 bit ~ 2048 bit 可配模数，支持 **PKCS#1 v1.5 随机填充** 与无填充教学对比模式，支持 **>1000 bit 长消息自动分块加解密**，并提供 **RSA + AES-256-GCM 混合加密** 对比模式。
* **轻量级 PKI / Root CA 认证中心**
  * 支持用户与服务节点提交 CSR、Root CA 签发类 X.509 JSON 数字证书、证书四重校验（CA 验签 / 有效期 / **CRL 吊销列表** / 主体身份匹配）与 JSON 持久化。
* **完整性、来源认证与防重放**
  * 采用 **Sign-then-Encrypt**（SHA-256 + RSA 数字签名），并在签名载荷中强制绑定 `Timestamp + Nonce`，拦截密文 1-bit 篡改与数据包重放。
* **零知识 WebSocket 密文中继与密码学透视面板**
  * 中继服务端不持有客户端私钥，仅做密文盲转发；前端提供实时密码学透视面板，直观展示证书序列号、SHA-256 摘要、RSA 数字签名、分块密文以及篡改/重放演练。
* **红队攻防演练台与一键安全审计报告**
  * 内置 5 组对照破解与攻防实验（48-bit Pollard's rho / Fermat 分解秒破、1024-bit 抗分解超时、MITM 公钥替换、密文篡改、数据包重放）与 1KB 载荷性能 Benchmark，并支持一键生成结构化 Markdown 安全审计报告。

---

## 系统架构

```mermaid
flowchart TB
    subgraph Client["Web 前端 (React + TypeScript + Tailwind)"]
        Chat["加密通信与密码学透视面板"]
        CA_UI["CA 认证中心 (签发 / CRL 吊销)"]
        Red_UI["红队攻防演练台 & 审计报告生成"]
    end

    subgraph Backend["FastAPI 后端"]
        Core["crypto_core (自主 RSA / CRT / SHA-256 签名 / 混合加密)"]
        PKI["pki_ca (Root CA / 类 X.509 证书 / CRL)"]
        Relay["relay_ws (零知识 WebSocket 中继 / ReplayGuard)"]
        Attack["attack_lab (Pollard's rho / Fermat / MITM / 篡改 / 重放 / 审计 / Benchmark)"]
    end

    Chat <--> Relay
    CA_UI <--> PKI
    Red_UI <--> Attack
    Attack --> Core
    PKI --> Core
```

---

## 实测性能 Benchmark（1 KB 载荷）

| RSA 模数 | 密钥生成 | RSA 分块加密 | RSA 解密 (CRT) | RSA 解密 (无 CRT) | CRT 加速比 | 混合加密 / 解密 (RSA+AES-GCM) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **512 bit** | ~32 ms | ~0.28 ms | ~4.3 ms | ~10.8 ms | **2.5x** | ~0.88 ms / ~0.18 ms |
| **1024 bit** | ~79 ms | ~0.35 ms | ~8.9 ms | ~26.6 ms | **3.0x** | ~0.13 ms / ~1.01 ms |

---

## 快速启动

### 方式一：本地开发启动

1. **启动后端（8000 端口）**
   ```bash
   cd backend
   pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8000
   ```

2. **启动前端（5173 端口）**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   浏览器访问 `http://localhost:5173`。

### 方式二：Docker Compose 一键启动
```bash
docker compose up --build
```
访问 `http://localhost:5173`（Nginx 自动反代 `/api` 与 `/ws`）。

### 运行全量测试与命令行演示
```bash
cd backend
python -m pytest -v
python scripts/demo_phase1.py
```
