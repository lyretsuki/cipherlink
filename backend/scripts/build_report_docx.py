"""Build submission-ready Word report from official template with diagrams & screenshots."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Sequence

import docx
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
from PIL import Image

TEMPLATE_PATH = Path(r"d:\study\key\课程报告模板模板.docx")
OUTPUT_DOCX_PATH = Path(r"d:\study\key\《密码学及应用》课程报告_CipherLink.docx")
FIGURES_DIR = Path(r"d:\study\key\a2a-secure\docs\figures")

USER_SCREENSHOTS = {
    "fig2_1": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873596505_42d1c32a.jpg"
    ),
    "fig2_2": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873603118_b9069ba5.jpg"
    ),
    "fig2_3": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873605083_6c936ba9.png"
    ),
    "fig2_4a": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873611220_9bab191c.png"
    ),
    "fig2_4b": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873613656_93663a75.jpg"
    ),
    "fig2_5": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873615416_3d1f1463.png"
    ),
    "fig2_6": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873619402_b42e42bc.jpg"
    ),
    "fig2_7": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873621215_272fe7c0.jpg"
    ),
    "fig2_8": Path(
        r"C:\Users\lyre\.gemini\antigravity\brain\1fc83b52-e14e-4e8c-9895-872beeb74390\.user_uploaded\media_1796873622937_e1e68906.jpg"
    ),
}


# ---------------------------------------------------------------------------
# Part A: Render crisp Chinese Architecture & Sequence PNGs via matplotlib
# ---------------------------------------------------------------------------


def _setup_matplotlib_fonts() -> None:
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False


def render_architecture_diagram(out_path: Path) -> None:
    _setup_matplotlib_fonts()
    fig, ax = plt.subplots(figsize=(10.5, 5.6), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 56)
    ax.axis("off")
    fig.patch.set_facecolor("#FFFFFF")

    # Outer containers
    fe_box = mpatches.FancyBboxPatch(
        (3, 33), 94, 20, boxstyle="round,pad=0.6,rounding_size=1.5",
        facecolor="#EFF6FF", edgecolor="#3B82F6", linewidth=1.6
    )
    be_box = mpatches.FancyBboxPatch(
        (3, 3), 94, 23, boxstyle="round,pad=0.6,rounding_size=1.5",
        facecolor="#F8FAFC", edgecolor="#0F172A", linewidth=1.6
    )
    ax.add_patch(fe_box)
    ax.add_patch(be_box)

    ax.text(50, 50.6, "Web 前端展示与交互层（React 18 + TypeScript + Tailwind CSS）",
            ha="center", va="center", fontsize=11.5, fontweight="bold", color="#1E3A8A")
    ax.text(50, 23.6, "FastAPI 后端密码学与安全通信服务层（Python 3.10 + WebSocket）",
            ha="center", va="center", fontsize=11.5, fontweight="bold", color="#0F172A")

    # Frontend modules
    fe_cards = [
        (6, 35.5, 27, 12.2, "加密通信与密码学透视面板", "Alice/Bob 端到端加密收发\n>1000 bit 长消息自动分块\nSHA-256 摘要/签名/密文实时透视", "#DBEAFE", "#2563EB"),
        (36.5, 35.5, 27, 12.2, "CA 认证中心管理台", "新节点注册与密钥对生成\n类 X.509 JSON 证书查看\nCRL 一键吊销与状态管理", "#DBEAFE", "#2563EB"),
        (67, 35.5, 27, 12.2, "红队攻防与压测演练台", "ATK-01 ~ ATK-05 攻防对照\n512/1024 bit 性能 Benchmark\n一键生成安全审计 Markdown 报告", "#DBEAFE", "#2563EB"),
    ]
    for x, y, w, h, title, desc, fc, ec in fe_cards:
        box = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.0",
            facecolor=fc, edgecolor=ec, linewidth=1.2
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 2.3, title, ha="center", va="center", fontsize=9.8, fontweight="bold", color="#1E293B")
        ax.text(x + w / 2, y + 4.3, desc, ha="center", va="center", fontsize=8.2, color="#334155", linespacing=1.45)

    # Backend modules (ordered to align cleanly under Frontend panels without crossing arrows)
    be_cards = [
        (6, 5.0, 20.5, 16.0, "relay_ws/\n零知识密文中继", "WebSocket 实时连接池\n密文盲转发（无私钥）\n信道抓包历史记录\nReplayGuard 防重放\n(Timestamp + Nonce)", "#E0F2FE", "#0284C7"),
        (28.5, 5.0, 20.5, 16.0, "crypto_core/\n自主 RSA 核心引擎", "40 轮 Miller-Rabin 检测\n迭代扩展欧几里得求逆\nCRT 解密加速 (~2.9x)\nPKCS#1 v1.5 / 无填充分块\nSHA-256 签名 / 混合对比", "#ECFDF5", "#059669"),
        (51, 5.0, 20.5, 16.0, "pki_ca/\n轻量级 PKI / CA", "CipherLink-Root-CA\nCSR 受理与证书签发\n四重校验（签/期/CRL/ID）\nCRL 证书吊销列表\nJSON 状态持久化", "#FEF3C7", "#D97706"),
        (73.5, 5.0, 20.5, 16.0, "attack_lab/\n攻防与审计引擎", "Pollard's rho 质因数分解\nFermat 弱模数分解\nMITM 公钥替换模拟\n1-bit 篡改与重放测试\nBenchmark 与审计报告", "#FFE4E6", "#E11D48"),
    ]
    for x, y, w, h, title, desc, fc, ec in be_cards:
        box = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1.0",
            facecolor=fc, edgecolor=ec, linewidth=1.2
        )
        ax.add_patch(box)
        ax.text(x + w / 2, y + h - 2.7, title, ha="center", va="center", fontsize=9.2, fontweight="bold", color="#0F172A", linespacing=1.25)
        ax.text(x + w / 2, y + 5.5, desc, ha="center", va="center", fontsize=7.6, color="#334155", linespacing=1.42)

    # Clean non-crossing vertical arrows connecting FE <-> BE
    arrow_kw = dict(arrowstyle="<->", color="#475569", lw=1.6, mutation_scale=13)
    ax.annotate("", xy=(16.25, 26.2), xytext=(16.25, 33.0), arrowprops=arrow_kw)
    ax.text(16.25, 29.6, "WebSocket + REST (密文包)", ha="center", va="center", fontsize=8.2, color="#1E293B",
            bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="none"))

    ax.annotate("", xy=(61.25, 26.2), xytext=(52.0, 33.0), arrowprops=arrow_kw)
    ax.text(56.6, 29.6, "CA 证书接口", ha="center", va="center", fontsize=8.2, color="#1E293B",
            bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="none"))

    ax.annotate("", xy=(83.75, 26.2), xytext=(83.75, 33.0), arrowprops=arrow_kw)
    ax.text(83.75, 29.6, "攻防 / 压测 / 审计 API", ha="center", va="center", fontsize=8.2, color="#1E293B",
            bbox=dict(boxstyle="round,pad=0.2", facecolor="white", edgecolor="none"))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight", dpi=220)
    plt.close(fig)


def render_sequence_diagram(out_path: Path) -> None:
    _setup_matplotlib_fonts()
    fig, ax = plt.subplots(figsize=(10.5, 6.2), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")
    fig.patch.set_facecolor("#FFFFFF")

    lanes = [
        (14, "发送方\nAlice", "#DBEAFE", "#2563EB"),
        (38, "Root CA\nCipherLink-Root-CA", "#FEF3C7", "#D97706"),
        (62, "零知识中继\nWebSocket Relay", "#E0F2FE", "#0284C7"),
        (86, "接收方\nBob", "#ECFDF5", "#059669"),
    ]

    for x, label, fc, ec in lanes:
        box = mpatches.FancyBboxPatch(
            (x - 10, 54), 20, 6.0, boxstyle="round,pad=0.3,rounding_size=0.8",
            facecolor=fc, edgecolor=ec, linewidth=1.4
        )
        ax.add_patch(box)
        ax.text(x, 57.0, label, ha="center", va="center", fontsize=9.2, fontweight="bold", color="#0F172A")
        ax.plot([x, x], [4, 54], linestyle="--", color="#94A3B8", linewidth=1.1, zorder=0)

    def msg(y: float, x1: float, x2: float, text: str, color: str = "#1E293B") -> None:
        ax.annotate(
            "", xy=(x2, y), xytext=(x1, y),
            arrowprops=dict(arrowstyle="->", color=color, lw=1.6, mutation_scale=13)
        )
        ax.text((x1 + x2) / 2, y + 1.3, text, ha="center", va="bottom", fontsize=8.3, color=color,
                bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none"))

    def note(y: float, x: float, text: str, fc: str = "#F1F5F9", ec: str = "#64748B") -> None:
        ax.text(x, y, text, ha="center", va="center", fontsize=8.0, color="#0F172A",
                bbox=dict(boxstyle="round,pad=0.35", facecolor=fc, edgecolor=ec, lw=1.0))

    # Stage 1
    note(50.5, 26, "阶段 1：自主生成 1024-bit RSA 密钥对与 CA 证书签发", fc="#FEF9C3", ec="#CA8A04")
    msg(46.0, 14, 38, "1. 提交 CSR (id='alice', 公钥 PK_A)", "#B45309")
    msg(41.5, 38, 14, "2. CA 私钥签名并签发数字证书 Cert_A", "#B45309")

    # Stage 2
    note(36.0, 50, "阶段 2：通信前身份认证（防 MITM 公钥替换与 CRL 吊销拦截）", fc="#E0F2FE", ec="#0284C7")
    msg(31.5, 86, 14, "3. 获取接收方数字证书 Cert_B（含公钥 PK_B）", "#0369A1")
    note(27.2, 14, "4. Root CA 公钥验签 Cert_B\n校验有效期 & CRL & 主体 ID", fc="#DCFCE7", ec="#16A34A")

    # Stage 3
    note(21.5, 50, "阶段 3：>1000 bit 长消息签名、分块加密与零知识盲转发", fc="#F3E8FF", ec="#7E22CE")
    note(16.8, 14, "5. 组装 {正文+Timestamp+Nonce}\nSHA-256+RSA 签名 + 分块加密", fc="#EFF6FF", ec="#2563EB")
    msg(12.2, 14, 62, "6. 发送密封包 {Cert_A, Cipher, Sig}", "#1D4ED8")
    msg(12.2, 62, 86, "7. 盲转发密文包（服务端无私钥）", "#1D4ED8")

    # Stage 4
    note(6.5, 86, "8. 校验 Cert_A & CRL -> CRT 解密\nReplayGuard 去重 -> SHA-256 验签", fc="#DCFCE7", ec="#15803D")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, bbox_inches="tight", dpi=220)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Part B: Populate official template using python-docx
# ---------------------------------------------------------------------------


def _set_run_font(
    run: docx.text.run.Run,
    cn_font: str = "宋体",
    en_font: str = "Times New Roman",
    size_pt: float = 12.0,
    bold: bool = False,
    color_rgb: Optional[tuple[int, int, int]] = None,
) -> None:
    run.font.name = en_font
    run.font.size = Pt(size_pt)
    run.bold = bold
    if color_rgb is not None:
        run.font.color.rgb = RGBColor(*color_rgb)
    r_pr = run._r.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    r_fonts.set(qn("w:ascii"), en_font)
    r_fonts.set(qn("w:hAnsi"), en_font)
    r_fonts.set(qn("w:eastAsia"), cn_font)
    r_fonts.set(qn("w:cs"), en_font)


def _new_paragraph(doc: docx.Document, anchor: Optional[docx.text.paragraph.Paragraph]):
    if anchor is not None:
        return anchor.insert_paragraph_before("")
    return doc.add_paragraph("")


def add_heading2(doc: docx.Document, anchor, text: str) -> None:
    p = _new_paragraph(doc, anchor)
    try:
        p.style = doc.styles["Heading 2"]
    except KeyError:
        pass
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.35
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    _set_run_font(r, cn_font="黑体", en_font="Times New Roman", size_pt=14.0, bold=True, color_rgb=(15, 23, 42))


def add_heading3(doc: docx.Document, anchor, text: str) -> None:
    p = _new_paragraph(doc, anchor)
    try:
        p.style = doc.styles["Heading 3"]
    except KeyError:
        pass
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.line_spacing = 1.35
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    _set_run_font(r, cn_font="黑体", en_font="Times New Roman", size_pt=12.0, bold=True, color_rgb=(30, 41, 59))


def add_body(
    doc: docx.Document,
    anchor,
    segments: Sequence[tuple[str, bool]],
    indent_pt: float = 24.0,
    space_after_pt: float = 4.0,
) -> None:
    """Add body paragraph supporting mixed normal/bold segments."""
    p = _new_paragraph(doc, anchor)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.first_line_indent = Pt(indent_pt)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after_pt)
    for text, is_bold in segments:
        r = p.add_run(text)
        _set_run_font(r, cn_font="宋体", en_font="Times New Roman", size_pt=12.0, bold=is_bold)


def add_bullet(doc: docx.Document, anchor, lead: str, rest: str) -> None:
    p = _new_paragraph(doc, anchor)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.left_indent = Pt(24)
    p.paragraph_format.first_line_indent = Pt(-12)
    p.paragraph_format.line_spacing = 1.45
    p.paragraph_format.space_after = Pt(3)
    r1 = p.add_run(f"• {lead}")
    _set_run_font(r1, cn_font="宋体", en_font="Times New Roman", size_pt=11.5, bold=True)
    r2 = p.add_run(rest)
    _set_run_font(r2, cn_font="宋体", en_font="Times New Roman", size_pt=11.5, bold=False)


def add_figure(
    doc: docx.Document,
    anchor,
    img_path: Path,
    caption: str,
    max_width_in: float = 5.6,
    max_height_in: float = 4.2,
) -> None:
    if not img_path.exists():
        raise FileNotFoundError(f"Missing figure: {img_path}")
    # Normalize any WebP/JPEG variant to standard PNG so python-docx always accepts it cleanly.
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    normalized_path = FIGURES_DIR / f"{img_path.stem}.png"
    with Image.open(img_path) as im:
        w_px, h_px = im.size
        im.convert("RGB").save(normalized_path, format="PNG")
    ratio = h_px / max(w_px, 1)
    width_in = max_width_in
    if width_in * ratio > max_height_in:
        width_in = max_height_in / ratio

    p_img = _new_paragraph(doc, anchor)
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(3)
    p_img.paragraph_format.keep_with_next = True
    run = p_img.add_run()
    run.add_picture(str(normalized_path), width=Inches(width_in))

    p_cap = _new_paragraph(doc, anchor)
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(8)
    rc = p_cap.add_run(caption)
    _set_run_font(rc, cn_font="黑体", en_font="Times New Roman", size_pt=10.5, bold=True, color_rgb=(51, 65, 85))


def add_styled_table(
    doc: docx.Document,
    anchor,
    title: str,
    headers: List[str],
    rows: List[List[str]],
    col_widths_in: Optional[List[float]] = None,
) -> None:
    p_title = _new_paragraph(doc, anchor)
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(8)
    p_title.paragraph_format.space_after = Pt(4)
    p_title.paragraph_format.keep_with_next = True
    rt = p_title.add_run(title)
    _set_run_font(rt, cn_font="黑体", en_font="Times New Roman", size_pt=10.5, bold=True)

    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER

    # Apply clean thin borders on the whole table
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="475569"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="475569"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="94A3B8"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        "</w:tblBorders>"
    )
    tbl_pr.append(borders)

    all_rows = [headers] + rows
    for r_idx, row_vals in enumerate(all_rows):
        row_cells = table.rows[r_idx].cells
        for c_idx, val in enumerate(row_vals):
            cell = row_cells[c_idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            if col_widths_in and c_idx < len(col_widths_in):
                cell.width = Inches(col_widths_in[c_idx])
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            p.paragraph_format.line_spacing = 1.2
            run = p.add_run(val)
            if r_idx == 0:
                _set_run_font(run, cn_font="黑体", en_font="Times New Roman", size_pt=9.5, bold=True, color_rgb=(15, 23, 42))
                shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="E2E8F0"/>')
                cell._tc.get_or_add_tcPr().append(shading)
            else:
                _set_run_font(run, cn_font="宋体", en_font="Times New Roman", size_pt=9.0, bold=False)

    if anchor is not None:
        anchor._p.addprevious(table._tbl)

    spacer = _new_paragraph(doc, anchor)
    spacer.paragraph_format.space_after = Pt(4)


def _remove_paragraph(p: docx.text.paragraph.Paragraph) -> None:
    el = p._element
    parent = el.getparent()
    if parent is not None:
        parent.remove(el)


def _enable_update_fields_on_open(doc: docx.Document) -> None:
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        el = OxmlElement("w:updateFields")
        el.set(qn("w:val"), "true")
        settings.append(el)


def build_report() -> None:
    fig1_1 = FIGURES_DIR / "fig1_1_architecture.png"
    fig1_2 = FIGURES_DIR / "fig1_2_sequence.png"
    render_architecture_diagram(fig1_1)
    render_sequence_diagram(fig1_2)

    doc = docx.Document(str(TEMPLATE_PATH))

    # Cover page title (index 11)
    p_title = doc.paragraphs[11]
    p_title.text = ""
    r_title = p_title.add_run("报告名称：CipherLink：基于自主 RSA 与 PKI 的端到端加密通信系统")
    _set_run_font(r_title, cn_font="黑体", en_font="Times New Roman", size_pt=16.0, bold=True)

    # Grab section-break anchor paragraphs BEFORE deleting hint/blank lines
    anchor_abstract = doc.paragraphs[40]
    anchor_ch1 = doc.paragraphs[49]
    anchor_ch2 = doc.paragraphs[57]

    # Remove template prompt hints & blank filler paragraphs while keeping section breaks intact
    to_remove = list(range(35, 40)) + list(range(42, 49)) + list(range(51, 57)) + list(range(59, len(doc.paragraphs)))
    for idx in sorted(to_remove, reverse=True):
        _remove_paragraph(doc.paragraphs[idx])

    # ------------------------------------------------------------------
    # 摘要
    # ------------------------------------------------------------------
    add_body(
        doc,
        anchor_abstract,
        [
            ("针对传统网络通信中明文传输易遭窃听、中心化服务器存在窥探与泄密风险、裸公钥交换易受中间人（MITM）替换攻击以及合法密文易被重放等安全威胁，本实验设计并实现了一套名为 ", False),
            ("CipherLink", True),
            (" 的 Web 端端到端加密（E2EE）通信与密码分析攻防系统。", False),
        ],
    )
    add_body(
        doc,
        anchor_abstract,
        [
            ("在核心算法层，系统采用纯 Python 完全", False),
            ("自主实现 RSA 非对称加密与数字签名引擎", True),
            ("（零第三方 RSA 库依赖），包含 40 轮 Miller-Rabin 概率素性检测、迭代版扩展欧几里得模逆元求解、中国剩余定理（CRT）解密加速，以及支持 ", False),
            ("32–2048 bit 可配模数", True),
            ("与", False),
            ("大于 1000 bit 长消息自动分块", True),
            ("的加解密机制，并提供 PKCS#1 v1.5 随机填充、无填充长度前缀对比模式以及 RSA + AES-256-GCM 混合加密基准对比。在身份认证与传输层，系统参考 X.509 数字证书规范自建轻量级 Root CA（", False),
            ("CipherLink-Root-CA", True),
            ("），实现了证书签发、四重合法性校验与 CRL 吊销列表；同时通过零知识 WebSocket 密文中继、", False),
            ("SHA-256 + RSA 数字签名", True),
            ("与 ", False),
            ("Timestamp + Nonce 防重放守卫", True),
            ("完整保障机密性、完整性、身份认证与不可否认性（CIANR）。", False),
        ],
    )
    add_body(
        doc,
        anchor_abstract,
        [
            ("在测试与创新方面，系统构建了直观的密码学透视面板与红队攻防演练台，围绕弱模数分解（Pollard's rho / Fermat）、大模数抗分解、MITM 公钥替换、1-bit 密文篡改与数据包重放开展了 5 组正反对照破解实验，结合自动化全项安全审计报告与 1KB 载荷 Benchmark 压测，清晰揭示了密码参数选型与协议防线协同的重要性，兼具课程教学验证价值与零信任安全通信工程实用性。", False),
        ],
    )

    # ------------------------------------------------------------------
    # 第一章 实验概述
    # ------------------------------------------------------------------
    add_heading2(doc, anchor_ch1, "1.1 背景分析与相关工作")
    add_body(
        doc,
        anchor_ch1,
        [
            ("在开放网络环境下，通信双方传输的报文可能经过多个不可信路由与中继节点。传统集中式通信系统虽然常在链路层部署传输加密，但中心服务器依然能够解密并留存用户明文，一旦服务器被攻陷或发生内部权限滥用，通信隐私便会彻底暴露。另一方面，单纯依赖非对称公钥加密仍无法解决三个关键难题：", False),
        ],
    )
    add_bullet(doc, anchor_ch1, "公钥归属权认证难题（MITM 风险）：", "若接收方仅向发送方发送裸公钥而不经过权威第三方认证，攻击者可在通信途中拦截并替换为自己的公钥，分别与双方完成加解密并无感窃听全部明文。")
    add_bullet(doc, anchor_ch1, "长消息与计算效率难题：", "教科书式 RSA 仅能对小于模数 n 的单块整数进行模幂运算，无法直接加密大于 1000 bit 的长报文；同时，如何加速大整数私钥解密并对比混合加密性能也是工程落地的重点。")
    add_bullet(doc, anchor_ch1, "完整性破坏与重放攻击风险：", "仅加密无法防止攻击者在信道中翻转密文比特破坏语义，也无法阻止攻击者截获一条合法密文后原样重发多次以欺骗接收方。")
    add_body(
        doc,
        anchor_ch1,
        [
            ("结合数字证书设计背景资料（http://www.youdzone.com/signature.html）与 TLS、PGP 等现代安全通信协议经验，解决上述威胁的标准路径是将", False),
            ("“自主 RSA 分块/混合加密 + PKI 数字证书与 CRL 吊销机制 + 散列数字签名 + 报文防重放”", True),
            ("深度协同。本实验据此构建了前后端分离的 CipherLink 安全通信与密码分析平台。", False),
        ],
    )

    add_heading2(doc, anchor_ch1, "1.2 系统总体架构与功能设计")
    add_body(
        doc,
        anchor_ch1,
        [
            ("CipherLink 采用前后端分离架构：前端基于 React 18、TypeScript 与 Tailwind CSS 构建，提供「加密通信与透视」「CA 认证中心」和「红队攻防与压测」三大功能视图；后端基于 Python FastAPI 与 WebSocket 实现，内部严格解耦为自主密码学引擎（crypto_core）、轻量级 PKI/CA 服务（pki_ca）、零知识密文中继（relay_ws）以及红队攻防与审计引擎（attack_lab）四大模块，系统总体架构如图 1-1 所示。", False),
        ],
    )
    add_figure(doc, anchor_ch1, fig1_1, "图 1-1 CipherLink 系统总体架构图", max_width_in=5.6, max_height_in=3.4)

    add_body(
        doc,
        anchor_ch1,
        [
            ("一次完整的端到端安全通信闭环包括密钥生成与证书签发、通信前身份与 CRL 校验、Sign-then-Encrypt 签名与分块加密、零知识盲转发、以及接收端解密去重与验签五个阶段。需要强调的是，中继服务端仅在内存中转发密文数据包与抓包记录，从不持有任何用户的 RSA 私钥。通信全流程时序如图 1-2 所示。", False),
        ],
    )
    add_figure(doc, anchor_ch1, fig1_2, "图 1-2 端到端加密通信与数字证书验签时序图", max_width_in=5.6, max_height_in=3.6)

    add_heading2(doc, anchor_ch1, "1.3 核心密码学实现原理")
    add_heading3(doc, anchor_ch1, "（1）自主实现 RSA 算法、CRT 加速与长消息分块机制")
    add_body(
        doc,
        anchor_ch1,
        [
            ("核心 RSA 引擎（位于 backend/app/crypto_core/）基于 Python 原生任意精度整数从零实现，未调用任何第三方 RSA 加密库：", False),
        ],
    )
    add_bullet(doc, anchor_ch1, "大素数生成与 40 轮 Miller-Rabin 检测：", "调用 secrets.randbits 生成密码学安全随机整数并强制最高位与最低位为 1，先利用前 50 个小素数快速试除筛除合数，再执行 40 轮 Miller-Rabin 概率素性检验（误判率低于 4^(-40)），确保生成模数 n = p × q 精确满足 32–2048 bit 目标位数。")
    add_bullet(doc, anchor_ch1, "迭代扩展欧几里得与 CRT 解密加速：", "公钥指数默认取 e = 65537（极小教学模数下自动降级为 17 或 3），采用迭代版扩展欧几里得算法求解私钥 d ≡ e^(-1) mod φ(n)。在密钥生成时同步预计算 dp = d mod (p-1)、dq = d mod (q-1) 与 qinv = q^(-1) mod p；解密时依据中国剩余定理（CRT）将一次大模数 n 的模幂拆解为两次半长模数 p、q 上的模幂后再合并，理论与实测均实现近 3 倍解密加速。")
    add_bullet(doc, anchor_ch1, ">1000 bit 长消息分块与双填充策略：", "设模数字节长度为 k = ceil(bit_length(n)/8)。在默认 PKCS1_V1_5 填充模式下，按每块最多 k - 11 字节切分明文并拼装随机非零填充块 0x00 || 0x02 || PS || 0x00 || M，使相同明文每次加密产生完全不同的密文；针对 32–64 bit 教学小模数（k < 12），设计了带 4 字节大端总长度前缀的 NONE 无填充定长切块方案，确保小模数同样能无损加解密大于 1000 bit 的长报文与前导零字节。")
    add_bullet(doc, anchor_ch1, "RSA + AES-256-GCM 混合加密对比模式：", "额外实现了每次通信随机生成 256-bit AES 会话密钥并用自主 RSA 封装的混合加密模式，用于与纯 RSA 分块加密做性能对照。")

    add_heading3(doc, anchor_ch1, "（2）轻量级 PKI / 数字证书签发与四重校验")
    add_body(
        doc,
        anchor_ch1,
        [
            ("Root CA（CipherLink-Root-CA）持有一对 1024-bit RSA 根密钥并将状态持久化为 JSON。用户提交包含主体 ID、显示名称、角色与公钥的 CSR 后，CA 分配唯一序列号与起止时间，对去除签名字段后的规范化 JSON 字节流（sort_keys=True）计算 SHA-256 摘要并用 CA 私钥签名生成 ca_signature。通信校验阶段依次核验：① CA 签名真伪（防公钥篡改/伪造）；② 当前 UTC 时间是否处于有效期内；③ 证书序列号是否未进入 CRL 吊销列表；④ 证书主体 ID 是否与通信目标一致。", False),
        ],
    )

    add_heading3(doc, anchor_ch1, "（3）消息完整性、来源认证与防重放设计")
    add_body(
        doc,
        anchor_ch1,
        [
            ("发送端严格遵循 Sign-then-Encrypt 原则：将明文正文、timestamp、128-bit 随机 nonce、sender_id 与 receiver_id 组装为规范化 JSON 字节流，先使用 SHA-256 散列与发送方 RSA 私钥完成数字签名（大模数严格采用 RFC 8017 EMSA-PKCS1-v1_5 DER 编码，教学极小模数兼容降级），再对整体载荷执行加密。接收端解密与验签后，由 ReplayGuard 校验 timestamp 是否在 ±300 秒窗口内且 nonce 此前未出现过，从而彻底阻断重放攻击。", False),
        ],
    )

    add_heading2(doc, anchor_ch1, "1.4 特色描述与应用前景")
    add_body(
        doc,
        anchor_ch1,
        [
            ("本系统的核心特色在于“全链路可透视、可动态演练、可量化对比”：用户不仅可以在界面上完成真实的加密通信和 CA 吊销拦截，还能在右侧密码学透视面板实时观察十六进制密文分块、摘要和签名，并在同一界面触发 1-bit 密文篡改与重放攻击，或者切换到红队攻防台执行自动化破解与 Benchmark 压测。该架构在高校密码学教学演示、内网高敏即时通信与轻量级设备安全接入等场景下具备良好的应用前景。", False),
        ],
    )

    # ------------------------------------------------------------------
    # 第二章 实验测试与分析
    # ------------------------------------------------------------------
    add_heading2(doc, anchor_ch2, "2.1 实验方案与测试环境搭建")
    add_body(
        doc,
        anchor_ch2,
        [
            ("实验在一台个人 PC（Windows 操作系统）上完成全流程搭建与验证。后端运行环境为 Python 3.10.8、FastAPI、Uvicorn、Pydantic、pytest 9.2.0 与 httpx，监听本地 8000 端口；前端运行环境为 Node.js v24.18.0、React 18、Vite 6.4.6、TypeScript 5.6 与 Tailwind CSS 3.4，监听本地 5173 端口，通过 Vite 代理与后端 REST API 及 WebSocket 实时通信。", False),
        ],
    )
    add_body(
        doc,
        anchor_ch2,
        [
            ("测试分为三个层次展开：① 运行 backend/tests/ 下基于 pytest 的 10 项自动化单元测试与 API 集成测试；② 运行命令行全流程演示脚本 demo_phase1.py；③ 在 Web 界面完成 CA 证书管理、>1000 bit 长消息加密收发、CRL 吊销阻断、实时篡改/重放演练、5 组攻防对比及 1KB 载荷性能压测并截图取证。", False),
        ],
    )

    add_heading2(doc, anchor_ch2, "2.2 功能测试与性能对比分析")
    add_heading3(doc, anchor_ch2, "（1）Root CA 数字证书签发与类 X.509 结构验证")
    add_body(
        doc,
        anchor_ch2,
        [
            ("系统启动后初始化 CipherLink-Root-CA（1024-bit RSA，指纹 9ddc987453e9b5dad3a9f9a7bbad7c22），并分别为 Alice 与 Bob 签发 1024-bit 数字证书。切换至「CA 认证中心」面板，可查看已签发证书目录、主体角色、模数位数及状态徽章，点击任意证书行即可在右侧展开完整类 X.509 JSON 证书结构与 Root CA 数字签名，如图 2-1 所示。", False),
        ],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_1"], "图 2-1 Web 端「CA 认证中心」面板与类 X.509 JSON 证书详情")

    add_heading3(doc, anchor_ch2, "（2）>1000 bit 长消息自主 RSA 分块加密、解密与验签实例")
    add_body(
        doc,
        anchor_ch2,
        [
            ("为充分验证题目对“模数规模大于 32 bit 且支持对长度大于 1000 bit 消息加密”的要求，在「加密通信与透视」页面由 Alice（1024-bit）向 Bob（1024-bit）发送一段超过 1000 bit 的中文长报文（实测 UTF-8 编码总长度为 4256 bit）。系统在纯自主 RSA 分块模式（PKCS#1 v1.5 填充）下自动将其切分为 6 个密文分块，经由零知识中继发送至接收方 Bob。", False),
        ],
    )
    add_body(
        doc,
        anchor_ch2,
        [
            ("Bob 接收后校验 Alice 证书、调用 CRT 加速私钥解密、验证 Nonce 新鲜度并核对 SHA-256 + RSA 数字签名，界面显示「已解密 & 验签通过」并完整还原原始长消息（图 2-2）。选中该消息后，右侧密码学透视面板清晰展示了本条报文的载荷 SHA-256 摘要（3ef8e445d2e77e473848b297e63517000e89a5ef669488435fe5719c9173dc5c）、完整 RSA 数字签名以及 6 块十六进制传输密文（图 2-3），证明服务端中继仅可见密文而无法窥探任何明文内容。", False),
        ],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_2"], "图 2-2 Alice 向 Bob 发送 4256 bit（6 块）长消息解密与验签通过界面")
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_3"], "图 2-3 密码学透视面板展示 SHA-256 摘要、RSA 签名及 6 块密文")

    add_heading3(doc, anchor_ch2, "（3）CRL 证书吊销拦截测试")
    add_body(
        doc,
        anchor_ch2,
        [
            ("在「CA 认证中心」对当前 Bob 所持有的 1024-bit 证书 CERT-20261210-0009 执行吊销操作，该证书状态立即更新为 REVOKED (CRL)（图 2-4a）。随后在开启 CA 证书校验的前提下再次向 Bob 发送消息“hello,Bob”，发送端在加密前验签时立即检测到证书已被吊销并触发红色安全拦截提示“Receiver certificate rejected: Certificate CERT-20261210-0009 has been revoked in CRL.”（图 2-4b），有效防止向密钥已泄露节点继续发送敏感信息。", False),
        ],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_4a"], "图 2-4(a) CA 认证中心将证书 CERT-20261210-0009 吊销并记入 CRL", max_width_in=5.4, max_height_in=1.2)
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_4b"], "图 2-4(b) 向已吊销证书的接收方发送消息时被 CA/CRL 校验直接阻断", max_width_in=5.2, max_height_in=3.8)

    add_heading3(doc, anchor_ch2, "（4）自动化测试与 1 KB 载荷性能 Benchmark 分析")
    add_body(
        doc,
        anchor_ch2,
        [
            ("后端全量自动化测试 python -m pytest -v 共 10 项用例全部通过（耗时 2.37s），涵盖 >1000 bit 长消息分块、48 bit 小模数无填充长度帧、数字签名篡改检测、CA 生命周期与 CRL 持久化、5 组攻防对照以及 REST 接口集成测试。在「红队攻防与压测」面板点击「运行性能压测」，针对 1 KB（1024 字节）标准载荷在 512 bit 与 1024 bit 模数下的实测耗时如图 2-5 所示，量化数据整理如表 2-1。", False),
        ],
    )
    add_styled_table(
        doc,
        anchor_ch2,
        "表 2-1 1 KB 载荷下自主 RSA 分块、CRT 加速与混合加密实测耗时对比",
        ["模数位数", "分块数", "密钥生成", "RSA 加密", "RSA 解密(CRT)", "RSA 解密(无CRT)", "CRT 加速比", "混合加密 / 解密"],
        [
            ["512 bit", "20", "37.98 ms", "1.11 ms", "12.63 ms", "37.06 ms", "2.93x", "3.20 / 0.65 ms"],
            ["1024 bit", "9", "464.05 ms", "1.24 ms", "29.81 ms", "86.99 ms", "2.92x", "0.52 / 3.08 ms"],
        ],
        col_widths_in=[0.75, 0.55, 0.78, 0.72, 0.90, 0.95, 0.75, 1.00],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_5"], "图 2-5 Web 端 1 KB 载荷密码学性能 Benchmark 实测对比图")

    add_body(
        doc,
        anchor_ch2,
        [
            ("由表 2-1 与图 2-5 可知：第一，在 512 bit 与 1024 bit 模数下，中国剩余定理（CRT）分别带来了 ", False),
            ("2.93 倍", True),
            (" 与 ", False),
            ("2.92 倍", True),
            (" 的解密提速，充分验证了半长模幂分解的工程优化效果；第二，随着密钥位数翻倍，纯 RSA 密钥生成耗时从 37.98 ms 升至 464.05 ms，私钥解密也成倍增加，而采用 RSA 封装会话密钥 + AES-256-GCM 加密正文的混合模式仅需对 32 字节会话密钥做一次 RSA 运算，1024 bit 下混合加解密耗时仅 0.52 ms / 3.08 ms，证明混合加密在大报文吞吐场景中具有显著性能优势。", False),
        ],
    )

    add_heading2(doc, anchor_ch2, "2.3 加密通信破解方案测试与成败分析")
    add_body(
        doc,
        anchor_ch2,
        [
            ("结合课程验收中“设计破解方案并分析成功或失败原因及未来改进方向”的要求，本实验在红队攻防演练台与实时信道内开展了 5 组攻防对照测试，实测界面如图 2-6 与图 2-7 所示，核心数据汇总如表 2-2。", False),
        ],
    )
    add_styled_table(
        doc,
        anchor_ch2,
        "表 2-2 CipherLink 破解方案与协议攻防对照测试结果汇总",
        ["编号", "破解 / 攻击方案", "实验配置", "攻防结果", "实测现象与耗时"],
        [
            ["ATK-01", "Pollard's rho 质因数分解", "48-bit 弱模数，无填充", "破解成功", "3.83 ms 分解出 p=adb06d, q=bd1def 并还原明文"],
            ["ATK-02", "Pollard's rho 质因数分解", "1024-bit 强模数，PKCS#1", "破解失败", "运行至 0.8s 超时上限（809.68 ms）仍无法分解"],
            ["ATK-03", "中间人公钥替换 (MITM)", "关闭 CA vs 开启 CA 校验", "对照（成 vs 败）", "关闭 CA 时窃取明文；开启后伪造证书被 CA 验签拦截"],
            ["ATK-04", "传输密文 1-bit 篡改", "翻转密文第 1 块末位比特", "破解失败", "触发 Invalid PKCS#1 v1.5 padding header 或验签拦截"],
            ["ATK-05", "合法密文数据包重放", "关闭防重放 vs 开启守卫", "对照（成 vs 败）", "关闭时重复接收；开启后捕获重复 Nonce 直接拦截"],
        ],
        col_widths_in=[0.65, 1.35, 1.30, 0.95, 2.15],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_6"], "图 2-6 红队攻防演练台 ATK-01 ~ ATK-05 破解成败对照测试结果")
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_7"], "图 2-7 实时信道「篡改 1-bit 重发」与「重放数据包」即时拦截及右侧透视")

    add_heading3(doc, anchor_ch2, "（1）破解成功案例分析：ATK-01（48-bit 弱模数分解）及弱配置对照")
    add_body(
        doc,
        anchor_ch2,
        [
            ("在 ATK-01 中，采用 48 bit 弱模数加密报文“CipherLink secret message intercepted on wire!”。利用 Brent 改进版 Pollard's rho 算法，系统仅耗时 ", False),
            ("3.83 ms", True),
            (" 便成功分解出两个素因子 p = 0xadb06d、q = 0xbd1def，进而通过扩展欧几里得算出私钥 d 并完整解密还原出明文。", False),
        ],
    )
    add_body(
        doc,
        anchor_ch2,
        [
            ("成功原因与发现的不足：", True),
            ("48 bit 模数对应的较小素因子仅约 24 bit，基于生日悖论的 Pollard's rho 算法期望迭代次数仅为 O(n^(1/4)) ≈ 2^12 次模乘，在现代 CPU 上可在数毫秒内攻破。同时，在 ATK-03（关闭 CA 验签）与 ATK-05（关闭防重放）的弱配置对照测试中（已由 pytest 自动化用例验证），即便未分解私钥，攻击者仍可通过替换裸公钥或重放截获密文突破防线。这说明：", False),
            ("① 满足题目“大于 32 bit”仅是最低教学门槛，实际安全通信必须使用至少 1024 bit（生产推荐 2048 bit）模数；② 仅实现加解密算法不足以保证系统安全，必须配套强制的 CA 身份绑定与 Nonce 防重放机制。", True),
        ],
    )

    add_heading3(doc, anchor_ch2, "（2）破解失败案例分析：ATK-02、ATK-04 及完整防护组")
    add_bullet(doc, anchor_ch2, "ATK-02（1024-bit 强模数分解超时失败，809.68 ms）：", "当模数提升至 1024 bit 时，随机大素数 p、q 均达到 512 bit，Pollard's rho 复杂度攀升至 O(2^256)，即便采用最先进的普通数域筛（GNFS）仍需极其庞大的计算资源，大整数分解难题（IFP）在有限时间内有效守护了私钥安全。")
    add_bullet(doc, anchor_ch2, "ATK-03（开启 CA 验签防御成功）：", "Eve 将 Bob 证书中的公钥替换为自己的公钥后，无法伪造匹配的 Root CA 签名，发送端验签失败（CA signature verification failed）直接中止会话，彻底阻断中间人攻击。")
    add_bullet(doc, anchor_ch2, "ATK-04（密文 1-bit 篡改破解失败）：", "在实时信道点击「篡改 1-bit 重发」（图 2-7）以及攻防台测试中，RSA 模幂的雪崩效应使篡改后的整块明文彻底失真，首先因破坏 0x00 || 0x02 || ... || 0x00 填充结构触发 Invalid PKCS#1 v1.5 padding header 异常而被丢弃；即便在无填充模式下，改动后的明文也无法通过 SHA-256 + RSA 验签。")
    add_bullet(doc, anchor_ch2, "ATK-05（开启 ReplayGuard 重放攻击失败）：", "在图 2-7 中点击「重放此数据包」，服务端解密验签后立即由 ReplayGuard 捕获重复使用的随机 Nonce（如 6baf56a52fd7... / 98d3f68c6881...），以“Duplicate nonce detected — replay attack blocked.”拒绝接收，防止历史指令被重复执行。")

    add_heading3(doc, anchor_ch2, "（3）一键全项安全审计与加固验证")
    add_body(
        doc,
        anchor_ch2,
        [
            ("使用系统内置的「一键全项安全审计与 Markdown 报告生成」功能对加固后的信道配置（1024-bit 模数 + 开启 CA 证书验签 + 开启防重放）进行全自动巡检，5 项检测总耗时 1712.02 ms，综合安全评分达到 ", False),
            ("100 / 100（评级：A 安全达标）", True),
            ("，并自动生成可直接归档的 Markdown 分析报告，如图 2-8 所示。", False),
        ],
    )
    add_figure(doc, anchor_ch2, USER_SCREENSHOTS["fig2_8"], "图 2-8 加固配置（1024-bit + CA + 防重放）全项安全审计报告（100/100 分）")

    # ------------------------------------------------------------------
    # 第三章 总结（直接追加在文档末尾）
    # ------------------------------------------------------------------
    add_body(
        doc,
        None,
        [
            ("本实验严格按照《密码学及应用》课程要求，从基础数论原语入手，独立设计并实现了基于自主 RSA 与轻量级 PKI 的端到端加密通信及红队攻防系统 CipherLink。通过本实验，获得了以下实践成果与理论体会：", False),
        ],
    )
    add_bullet(doc, None, "深入掌握自主非对称密码工程实现：", "从零手写了 Miller-Rabin 素性检测、迭代扩展欧几里得、CRT 解密加速（实测提速约 2.9 倍）及长消息分块加解密算法，不仅完整支持 32–2048 bit 模数与 4256 bit 等长消息的安全加解密，还通过 1KB Benchmark 定量体会到纯 RSA 分块与 RSA+AES-GCM 混合加密在计算开销上的本质差异。")
    add_bullet(doc, None, "打通了 CIANR 全链路安全闭环：", "系统将加密算法与自建 CipherLink-Root-CA 数字证书、CRL 吊销列表、SHA-256 + RSA 数字签名以及 Timestamp + Nonce 防重放守卫有机结合，真实实现了机密性、完整性、来源认证与不可否认性的统一。")
    add_bullet(doc, None, "通过以攻促防深化了协议安全认知：", "5 组正反对照破解实验清楚表明，密码系统的安全性取决于最短的一块木板——小模数（48 bit）可被 Pollard's rho 在 3.83 ms 内攻破，关闭 CA 校验或防重放守卫同样会导致体系失陷；只有强密钥规模、权威证书认证、强随机填充与报文新鲜度校验协同工作，才能有效抵御现实攻击。")
    add_body(
        doc,
        None,
        [
            ("未来可改进方向：", True),
            ("第一，将填充机制由 PKCS#1 v1.5 进一步升级为抗选择密文攻击能力更强的 ", False),
            ("RSA-OAEP", True),
            (" 填充；第二，引入临时椭圆曲线密钥协商（", False),
            ("ECDHE", True),
            ("）以提供会话级前向保密（Forward Secrecy），防止长期私钥未来泄露波及历史密文；第三，利用浏览器 WebAssembly 或原生 BigInt 将自主 RSA 运算完全下沉至浏览器前端沙箱内本地执行，进一步强化零信任安全边界。", False),
        ],
    )

    _enable_update_fields_on_open(doc)
    doc.save(str(OUTPUT_DOCX_PATH))
    print(f"Successfully generated: {OUTPUT_DOCX_PATH}")


if __name__ == "__main__":
    build_report()
