#!/usr/bin/env python3
"""
Genera una Constancia de Integridad y Cadena de Custodia en PDF
a partir de un archivo JSON generado por el backend de Lacre.

Uso:
    python3 custody_pdf.py <input.json> <output.pdf>
"""

import json
import sys
import textwrap
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas


PAGE_W, PAGE_H = A4
MARGIN_X = 18 * mm
MARGIN_TOP = 18 * mm
MARGIN_BOTTOM = 18 * mm
CONTENT_W = PAGE_W - 2 * MARGIN_X


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def build_pdf(data: dict, out_path: str) -> None:
    c = canvas.Canvas(out_path, pagesize=A4)
    c.setTitle("Constancia de Integridad y Cadena de Custodia - Lacre")
    c.setAuthor("Lacre")

    page_num = 1
    y = PAGE_H - MARGIN_TOP

    def draw_footer() -> None:
        c.saveState()
        c.setStrokeColorRGB(0.80, 0.82, 0.85)
        c.setLineWidth(0.5)
        c.line(MARGIN_X, MARGIN_BOTTOM - 4 * mm, PAGE_W - MARGIN_X, MARGIN_BOTTOM - 4 * mm)
        c.setFont("Helvetica", 7.5)
        c.setFillColorRGB(0.40, 0.44, 0.50)
        c.drawString(
            MARGIN_X,
            MARGIN_BOTTOM - 8 * mm,
            "Lacre — Constancia criptografica de resguardo y trazabilidad (SHA-256)",
        )
        c.drawRightString(PAGE_W - MARGIN_X, MARGIN_BOTTOM - 8 * mm, f"Pagina {page_num}")
        c.restoreState()

    def new_page() -> None:
        nonlocal y, page_num
        draw_footer()
        c.showPage()
        page_num += 1
        y = PAGE_H - MARGIN_TOP

    def ensure_space(needed_mm: float) -> None:
        if y - (needed_mm * mm) < MARGIN_BOTTOM:
            new_page()

    def draw_section_title(title: str) -> None:
        nonlocal y
        ensure_space(12)
        y -= 3 * mm
        c.setFillColorRGB(0.10, 0.16, 0.28)
        c.setFont("Helvetica-Bold", 11)
        c.drawString(MARGIN_X, y, title)
        y -= 2 * mm
        c.setStrokeColorRGB(0.16, 0.27, 0.46)
        c.setLineWidth(0.9)
        c.line(MARGIN_X, y, PAGE_W - MARGIN_X, y)
        y -= 5 * mm

    def draw_kv(label: str, value: str, mono: bool = False) -> None:
        nonlocal y
        val_str = str(value) if value not in (None, "") else "-"
        wrap_width = 74 if mono else 82
        lines = textwrap.wrap(val_str, width=wrap_width) or ["-"]
        ensure_space(4.5 * len(lines) + 2)
        c.setFont("Helvetica-Bold", 8.5)
        c.setFillColorRGB(0.22, 0.26, 0.33)
        c.drawString(MARGIN_X, y, f"{label}:")
        c.setFont("Courier" if mono else "Helvetica", 8.2 if mono else 8.5)
        c.setFillColorRGB(0.08, 0.10, 0.14)
        for idx, line in enumerate(lines):
            c.drawString(MARGIN_X + 34 * mm, y - (idx * 4.2 * mm), line)
        y -= (len(lines) * 4.2 + 1.2) * mm

    # --- ENCABEZADO PRINCIPAL ---
    c.setFillColorRGB(0.09, 0.14, 0.24)
    c.rect(MARGIN_X, y - 16 * mm, CONTENT_W, 18 * mm, stroke=0, fill=1)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 12.5)
    c.drawString(MARGIN_X + 5 * mm, y - 5.5 * mm, "CONSTANCIA DE INTEGRIDAD Y CADENA DE CUSTODIA")
    c.setFont("Helvetica", 8.5)
    c.setFillColorRGB(0.84, 0.88, 0.95)
    tenant_name = data.get("tenant_name") or "Estudio Juridico"
    generated_at = data.get("generated_at") or ""
    c.drawString(MARGIN_X + 5 * mm, y - 11.5 * mm, f"{tenant_name}   |   Emitido: {generated_at}")
    y -= 22 * mm

    # --- 1. DATOS DEL EXPEDIENTE ---
    case_info = data.get("case", {})
    req_info = data.get("requested_by", {})

    draw_section_title("1. Datos del Expediente y Emision")
    draw_kv("Caratula", case_info.get("title", ""))
    draw_kv("Referencia", case_info.get("reference_code", ""))
    draw_kv("ID Expediente", case_info.get("id", ""), mono=True)
    draw_kv("Estado", case_info.get("status", ""))
    draw_kv("Titular", case_info.get("owner", ""))
    draw_kv("Alta", case_info.get("created_at", ""))
    if case_info.get("closed_at"):
        draw_kv("Cierre", case_info.get("closed_at", ""))

    req_label = req_info.get("label", "")
    if req_info.get("dni"):
        req_label += f" — DNI {req_info['dni']}"
    draw_kv("Solicitado por", req_label)

    # --- 2. INVENTARIO DOCUMENTAL ---
    docs = data.get("documents", [])
    draw_section_title(f"2. Documentos Resguardados en Boveda ({len(docs)})")

    if not docs:
        ensure_space(8)
        c.setFont("Helvetica-Oblique", 8.5)
        c.setFillColorRGB(0.45, 0.48, 0.54)
        c.drawString(MARGIN_X, y, "No hay documentos cargados en este expediente al momento de la emision.")
        y -= 6 * mm
    else:
        for idx, doc in enumerate(docs, start=1):
            fname_lines = textwrap.wrap(doc.get("filename") or "documento.bin", width=85) or ["documento.bin"]
            ensure_space(16 + 4 * len(fname_lines))

            c.setFillColorRGB(0.95, 0.96, 0.98)
            box_h = (13.5 + 3.8 * len(fname_lines)) * mm
            c.rect(MARGIN_X, y - box_h + 3 * mm, CONTENT_W, box_h, stroke=0, fill=1)

            c.setFillColorRGB(0.08, 0.12, 0.20)
            c.setFont("Helvetica-Bold", 8.8)
            for l_idx, fline in enumerate(fname_lines):
                prefix = f"{idx}. " if l_idx == 0 else "   "
                c.drawString(MARGIN_X + 2.5 * mm, y - (l_idx * 3.8 * mm), f"{prefix}{fline}")
            y -= (len(fname_lines) * 3.8 + 0.8) * mm

            c.setFont("Helvetica", 7.8)
            c.setFillColorRGB(0.28, 0.32, 0.38)
            vis = "Visible en portal cliente" if doc.get("client_visible") else "Solo uso interno"
            meta = (
                f"Tamano: {format_bytes(int(doc.get('size_bytes', 0)))}  |  "
                f"Subido por: {doc.get('uploaded_by') or '-'}  |  "
                f"Fecha: {doc.get('created_at') or '-'}  |  {vis}"
            )
            c.drawString(MARGIN_X + 2.5 * mm, y, meta[:115])
            y -= 4.2 * mm

            c.setFont("Courier", 7.5)
            c.setFillColorRGB(0.12, 0.16, 0.24)
            c.drawString(MARGIN_X + 2.5 * mm, y, f"SHA-256: {doc.get('sha256') or '-'}")
            y -= 4.0 * mm
            c.drawString(MARGIN_X + 2.5 * mm, y, f"Doc ID : {doc.get('id') or '-'}")
            y -= 6.5 * mm

    # --- 3. TRAZABILIDAD Y AUDITORIA ---
    events = data.get("audit_events", [])
    draw_section_title(f"3. Registro Cronologico de Auditoria ({len(events)} eventos)")

    if not events:
        ensure_space(8)
        c.setFont("Helvetica-Oblique", 8.5)
        c.setFillColorRGB(0.45, 0.48, 0.54)
        c.drawString(MARGIN_X, y, "Sin eventos de auditoria registrados para este expediente.")
        y -= 6 * mm
    else:
        ensure_space(8)
        c.setFont("Helvetica-Bold", 7.8)
        c.setFillColorRGB(0.22, 0.26, 0.33)
        c.drawString(MARGIN_X, y, "ID / Fecha")
        c.drawString(MARGIN_X + 42 * mm, y, "Accion")
        c.drawString(MARGIN_X + 86 * mm, y, "Actor")
        c.drawString(MARGIN_X + 136 * mm, y, "Hash Cadena (prefijo)")
        y -= 3.5 * mm
        c.setStrokeColorRGB(0.75, 0.78, 0.82)
        c.setLineWidth(0.4)
        c.line(MARGIN_X, y, PAGE_W - MARGIN_X, y)
        y -= 4.2 * mm

        for ev in events:
            ensure_space(6)
            ev_id = str(ev.get("id", ""))
            ev_dt = str(ev.get("created_at", ""))[:19]
            ev_act = str(ev.get("action", ""))[:26]
            ev_actor = str(ev.get("actor", ""))[:28]
            ev_hash = str(ev.get("entry_hash", ""))[:18] + "..."

            c.setFont("Helvetica", 7.4)
            c.setFillColorRGB(0.12, 0.14, 0.18)
            c.drawString(MARGIN_X, y, f"#{ev_id} {ev_dt}")
            c.drawString(MARGIN_X + 42 * mm, y, ev_act)
            c.drawString(MARGIN_X + 86 * mm, y, ev_actor)
            c.setFont("Courier", 7.2)
            c.drawString(MARGIN_X + 136 * mm, y, ev_hash)
            y -= 4.5 * mm

    draw_footer()
    c.save()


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