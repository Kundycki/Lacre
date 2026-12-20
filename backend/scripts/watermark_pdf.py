#!/usr/bin/env python3
import hashlib
import sys
import fitz  # PyMuPDF


def deterministic_angle(seed_str: str, low: int = 35, high: int = 45) -> float:
    digest = hashlib.sha256(seed_str.encode("utf-8")).digest()
    span = (high - low) + 1
    return float(low + (digest[0] % span))


def main() -> int:
    # Acepta 6 args (sin DNI) o 7 args (con DNI) para mantener compatibilidad con main.cpp
    if len(sys.argv) not in (7, 8):
        return 2

    in_path, out_path, tenant_name, actor_label, timestamp, doc_id = sys.argv[1:7]
    dni = sys.argv[7].strip() if len(sys.argv) == 8 else ""

    doc = fitz.open(in_path)
    if doc.needs_pass:
        doc.close()
        return 3

    parts = [f"LACRE · {tenant_name}", actor_label]
    if dni:
        parts.append(f"DNI {dni}")
    stamp_text = "  |  ".join(parts)
    footer_text = f"Descargado por {actor_label}" + (f" · DNI {dni}" if dni else "") + f" · {timestamp} · ID {doc_id[:8]}"

    # Tres bandas verticales (arriba, centro, abajo) con leve desplazamiento
    band_factors = [
        (0.10, 0.30, 1),
        (0.06, 0.56, -1),
        (0.12, 0.80, 1),
    ]

    for page_idx, page in enumerate(doc):
        rect = page.rect
        font_size = max(10, min(14, rect.width * 0.022))

        for band_idx, (x_fac, y_fac, direction) in enumerate(band_factors):
            seed = f"{doc_id}|{actor_label}|{dni}|{page_idx}|{band_idx}"
            base_angle = deterministic_angle(seed, 35, 45)
            angle = base_angle if direction > 0 else -base_angle

            pivot = fitz.Point(rect.width * x_fac, rect.height * y_fac)
            matrix = fitz.Matrix(angle)

            page.insert_text(
                pivot,
                stamp_text,
                fontsize=font_size,
                color=(0.68, 0.68, 0.68),
                overlay=True,
                fill_opacity=0.26,
                morph=(pivot, matrix),
            )

        # Pie discreto con trazabilidad exacta
        footer_box = fitz.Rect(18, rect.height - 22, rect.width - 18, rect.height - 6)
        page.insert_textbox(
            footer_box,
            footer_text,
            fontsize=7.0,
            color=(0.45, 0.45, 0.45),
            align=fitz.TEXT_ALIGN_RIGHT,
            overlay=True,
        )

    doc.save(out_path, deflate=True, garbage=3)
    doc.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())