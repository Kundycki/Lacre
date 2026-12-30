#!/usr/bin/env python3
"""
Genera una Constancia de Integridad y Cadena de Custodia en PDF
usando PyMuPDF (fitz) a partir de un JSON generado por el backend de Lacre.

Uso:
    python3 custody_pdf.py <input.json> <output.pdf>
"""

import json
import sys
import textwrap
import fitz  # PyMuPDF


MM = 72.0 / 25.4
PAGE_W = 595.0  # A4
PAGE_H = 842.0
MARGIN_X = 18 * MM
MARGIN_TOP = 18 * MM
MARGIN_BOTTOM = 18 * MM
CONTENT_W = PAGE_W - 2 * MARGIN_X


def safe_text(val) -> str:
    if val is None:
        return "-"
    s = str(val).strip()
    if not s:
        return "-"
    return s.replace("—", "-").replace("–", "-")


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def build_pdf(data: dict, out_path: str) -> None:
    doc = fitz.open()
    doc.set_metadata({
        "title": "Constancia de Integridad y Cadena de Custodia - Lacre",
        "author": "Lacre",
    })

    page = doc.new_page(width=PAGE_W, height=PAGE_H)
    page_num = 1
    y = MARGIN_TOP

    def draw_footer(p, num: int) -> None:
        fy = PAGE_H - MARGIN_BOTTOM + 4 * MM
        p.draw_line(
            fitz.Point(MARGIN_X, fy),
            fitz.Point(PAGE_W - MARGIN_X, fy),
            color=(0.80, 0.82, 0.85),
            width=0.5,
        )
        p.insert_text(
            fitz.Point(MARGIN_X, fy + 4.5 * MM),
            "Lacre - Constancia criptografica de resguardo y trazabilidad (SHA-256)",
            fontsize=7.5,
            fontname="helv",
            color=(0.40, 0.44, 0.50),
        )
        right_txt = f"Pagina {num}"
        tw = fitz.get_text_length(right_txt, fontname="helv", fontsize=7.5)
        p.insert_text(
            fitz.Point(PAGE_W - MARGIN_X - tw, fy + 4.5 * MM),
            right_txt,
            fontsize=7.5,
            fontname="helv",
            color=(0.40, 0.44, 0.50),
        )

    def new_page() -> None:
        nonlocal page, page_num, y
        draw_footer(page, page_num)
        page = doc.new_page(width=PAGE_W, height=PAGE_H)
        page_num += 1
        y = MARGIN_TOP

    def ensure_space(needed_mm: float) -> None:
        if y + (needed_mm * MM) > PAGE_H - MARGIN_BOTTOM:
            new_page()

    def draw_section_title(title: str) -> None:
        nonlocal y
        ensure_space(12)
        y += 3 * MM
        page.insert_text(
            fitz.Point(MARGIN_X, y + 3.5 * MM),
            safe_text(title),
            fontsize=11,
            fontname="hebo",
            color=(0.10, 0.16, 0.28),
        )
        y += 5.5 * MM
        page.draw_line(
            fitz.Point(MARGIN_X, y),
            fitz.Point(PAGE_W - MARGIN_X, y),
            color=(0.16, 0.27, 0.46),
            width=0.9,
        )
        y += 5.5 * MM

    def draw_kv(label: str, value, mono: bool = False) -> None:
        nonlocal y
        val_str = safe_text(value)
        wrap_width = 74 if mono else 82
        lines = textwrap.wrap(val_str, width=wrap_width) or ["-"]
        ensure_space(4.5 * len(lines) + 2)
        page.insert_text(
            fitz.Point(MARGIN_X, y),
            f"{label}:",
            fontsize=8.5,
            fontname="hebo",
            color=(0.22, 0.26, 0.33),
        )
        for idx, line in enumerate(lines):
            page.insert_text(
                fitz.Point(MARGIN_X + 34 * MM, y + idx * 4.2 * MM),
                line,
                fontsize=8.2 if mono else 8.5,
                fontname="cour" if mono else "helv",
                color=(0.08, 0.10, 0.14),
            )
        y += (len(lines) * 4.2 + 1.4) * MM

    # --- ENCABEZADO PRINCIPAL ---
    page.draw_rect(
        fitz.Rect(MARGIN_X, y, PAGE_W - MARGIN_X, y + 18 * MM),
        color=None,
        fill=(0.09, 0.14, 0.24),
        width=0,
    )
    page.insert_text(
        fitz.Point(MARGIN_X + 5 * MM, y + 7.5 * MM),
        "CONSTANCIA DE INTEGRIDAD Y CADENA DE CUSTODIA",
        fontsize=12.5,
        fontname="hebo",
        color=(1.0, 1.0, 1.0),
    )
    tenant_name = safe_text(data.get("tenant_name") or "Estudio Juridico")
    generated_at = safe_text(data.get("generated_at") or "")
    page.insert_text(
        fitz.Point(MARGIN_X + 5 * MM, y + 13.5 * MM),
        f"{tenant_name}   |   Emitido: {generated_at}",
        fontsize=8.5,
        fontname="helv",
        color=(0.84, 0.88, 0.95),
    )
    y += 23 * MM

    # --- 1. DATOS DEL EXPEDIENTE ---
    case_info = data.get("case") or {}
    req_info = data.get("requested_by") or {}

    draw_section_title("1. Datos del Expediente y Emision")
    draw_kv("Caratula", case_info.get("title", ""))
    draw_kv("Referencia", case_info.get("reference_code", ""))
    draw_kv("ID Expediente", case_info.get("id", ""), mono=True)
    draw_kv("Estado", case_info.get("status", ""))
    draw_kv("Titular", case_info.get("owner", ""))
    draw_kv("Alta", case_info.get("created_at", ""))
    if case_info.get("closed_at"):
        draw_kv("Cierre", case_info.get("closed_at", ""))

    req_label = safe_text(req_info.get("label", ""))
    if req_info.get("dni"):
        req_label += f" - DNI {req_info['dni']}"
    draw_kv("Solicitado por", req_label)

    # --- 2. INVENTARIO DOCUMENTAL ---
    docs = data.get("documents") or []
    draw_section_title(f"2. Documentos Resguardados en Boveda ({len(docs)})")

    if not docs:
        ensure_space(8)
        page.insert_text(
            fitz.Point(MARGIN_X, y),
            "No hay documentos cargados en este expediente al momento de la emision.",
            fontsize=8.5,
            fontname="heit",
            color=(0.45, 0.48, 0.54),
        )
        y += 6 * MM
    else:
        for idx, item in enumerate(docs, start=1):
            fname = safe_text(item.get("filename") or "documento.bin")
            fname_lines = textwrap.wrap(fname, width=85) or ["documento.bin"]
            box_h = (13.5 + 3.8 * len(fname_lines)) * MM
            ensure_space(box_h / MM + 4)

            box_top = y - 3.2 * MM
            page.draw_rect(
                fitz.Rect(MARGIN_X, box_top, PAGE_W - MARGIN_X, box_top + box_h),
                color=None,
                fill=(0.95, 0.96, 0.98),
                width=0,
            )

            for l_idx, fline in enumerate(fname_lines):
                prefix = f"{idx}. " if l_idx == 0 else "   "
                page.insert_text(
                    fitz.Point(MARGIN_X + 2.5 * MM, y + l_idx * 3.8 * MM),
                    f"{prefix}{fline}",
                    fontsize=8.8,
                    fontname="hebo",
                    color=(0.08, 0.12, 0.20),
                )
            y += (len(fname_lines) * 3.8 + 1.0) * MM

            vis = "Visible en portal cliente" if item.get("client_visible") else "Solo uso interno"
            meta = (
                f"Tamano: {format_bytes(int(item.get('size_bytes', 0)))}  |  "
                f"Subido por: {safe_text(item.get('uploaded_by'))}  |  "
                f"Fecha: {safe_text(item.get('created_at'))}  |  {vis}"
            )
            page.insert_text(
                fitz.Point(MARGIN_X + 2.5 * MM, y),
                meta[:115],
                fontsize=7.8,
                fontname="helv",
                color=(0.28, 0.32, 0.38),
            )
            y += 4.2 * MM

            page.insert_text(
                fitz.Point(MARGIN_X + 2.5 * MM, y),
                f"SHA-256: {safe_text(item.get('sha256'))}",
                fontsize=7.5,
                fontname="cour",
                color=(0.12, 0.16, 0.24),
            )
            y += 4.0 * MM

            page.insert_text(
                fitz.Point(MARGIN_X + 2.5 * MM, y),
                f"Doc ID : {safe_text(item.get('id'))}",
                fontsize=7.5,
                fontname="cour",
                color=(0.12, 0.16, 0.24),
            )
            y += 6.5 * MM

    # --- 3. TRAZABILIDAD Y AUDITORIA ---
    events = data.get("audit_events") or []
    draw_section_title(f"3. Registro Cronologico de Auditoria ({len(events)} eventos)")

    if not events:
        ensure_space(8)
        page.insert_text(
            fitz.Point(MARGIN_X, y),
            "Sin eventos de auditoria registrados para este expediente.",
            fontsize=8.5,
            fontname="heit",
            color=(0.45, 0.48, 0.54),
        )
        y += 6 * MM
    else:
        ensure_space(10)
        page.insert_text(fitz.Point(MARGIN_X, y), "ID / Fecha", fontsize=7.8, fontname="hebo", color=(0.22, 0.26, 0.33))
        page.insert_text(fitz.Point(MARGIN_X + 42 * MM, y), "Accion", fontsize=7.8, fontname="hebo", color=(0.22, 0.26, 0.33))
        page.insert_text(fitz.Point(MARGIN_X + 86 * MM, y), "Actor", fontsize=7.8, fontname="hebo", color=(0.22, 0.26, 0.33))
        page.insert_text(fitz.Point(MARGIN_X + 136 * MM, y), "Hash Cadena (prefijo)", fontsize=7.8, fontname="hebo", color=(0.22, 0.26, 0.33))
        y += 2.2 * MM
        page.draw_line(
            fitz.Point(MARGIN_X, y),
            fitz.Point(PAGE_W - MARGIN_X, y),
            color=(0.75, 0.78, 0.82),
            width=0.4,
        )
        y += 4.5 * MM

        for ev in events:
            ensure_space(6)
            ev_id = safe_text(ev.get("id", ""))
            ev_dt = safe_text(ev.get("created_at", ""))[:19]
            ev_act = safe_text(ev.get("action", ""))[:26]
            ev_actor = safe_text(ev.get("actor", ""))[:28]
            ev_hash = safe_text(ev.get("entry_hash", ""))[:18] + "..."

            page.insert_text(fitz.Point(MARGIN_X, y), f"#{ev_id} {ev_dt}", fontsize=7.4, fontname="helv", color=(0.12, 0.14, 0.18))
            page.insert_text(fitz.Point(MARGIN_X + 42 * MM, y), ev_act, fontsize=7.4, fontname="helv", color=(0.12, 0.14, 0.18))
            page.insert_text(fitz.Point(MARGIN_X + 86 * MM, y), ev_actor, fontsize=7.4, fontname="helv", color=(0.12, 0.14, 0.18))
            page.insert_text(fitz.Point(MARGIN_X + 136 * MM, y), ev_hash, fontsize=7.2, fontname="cour", color=(0.12, 0.14, 0.18))
            y += 4.5 * MM

    draw_footer(page, page_num)
    doc.save(out_path, deflate=True)
    doc.close()


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Uso: custody_pdf.py <input.json> <output.pdf>\n")
        return 2
    in_path, out_path = sys.argv[1], sys.argv[2]
    try:
        with open(in_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        build_pdf(data, out_path)
        return 0
    except Exception as exc:
        sys.stderr.write(f"Error generando PDF de custodia: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())