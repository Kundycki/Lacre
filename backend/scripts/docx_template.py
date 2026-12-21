#!/usr/bin/env python3
"""
Inspección y renderizado seguro de plantillas Word (.docx) para Lacre.
Uso:
  python3 docx_template.py inspect <input.docx>
  python3 docx_template.py render <input.docx> <output.docx> <vars.json>
"""

import json
import os
import re
import sys
import zipfile
from docxtpl import DocxTemplate
from jinja2 import DebugUndefined
from jinja2.sandbox import SandboxedEnvironment

MAX_DOCX_COMPRESSED_BYTES = 15 * 1024 * 1024      # 15 MB
MAX_DOCX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024    # 50 MB (anti zip-bomb)
MAX_ZIP_ENTRIES = 500
VALID_VAR_RE = re.compile(r"^[a-zA-Z0-9_]{1,64}$")


def make_safe_jinja_env() -> SandboxedEnvironment:
    return SandboxedEnvironment(
        undefined=DebugUndefined,
        autoescape=True,
    )


def validate_docx_zip(path: str) -> None:
    if not os.path.isfile(path):
        raise ValueError("El archivo .docx no existe.")

    size = os.path.getsize(path)
    if size == 0 or size > MAX_DOCX_COMPRESSED_BYTES:
        raise ValueError("El archivo .docx está vacío o supera el tamaño máximo permitido (15 MB).")

    if not zipfile.is_zipfile(path):
        raise ValueError("El archivo no es un documento Word (.docx) válido.")

    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise ValueError("El archivo .docx contiene demasiadas entradas internas.")

        total_uncompressed = sum(info.file_size for info in infos)
        if total_uncompressed > MAX_DOCX_UNCOMPRESSED_BYTES:
            raise ValueError("El archivo .docx excede el límite seguro al descomprimirse.")

        names = {info.filename for info in infos}
        if "word/document.xml" not in names:
            raise ValueError("Estructura .docx inválida (falta word/document.xml).")


def extract_variables(docx_path: str) -> list[str]:
    validate_docx_zip(docx_path)
    env = make_safe_jinja_env()
    tpl = DocxTemplate(docx_path)
    raw_vars = tpl.get_undeclared_template_variables(jinja_env=env)
    valid = sorted(v for v in raw_vars if VALID_VAR_RE.match(v))
    return valid


def cmd_inspect(docx_path: str) -> dict:
    variables = extract_variables(docx_path)
    return {"ok": True, "variables": variables}


def cmd_render(input_path: str, output_path: str, vars_json_path: str) -> dict:
    validate_docx_zip(input_path)

    with open(vars_json_path, "r", encoding="utf-8") as f:
        raw_ctx = json.load(f)

    if not isinstance(raw_ctx, dict):
        raise ValueError("El archivo de variables debe ser un objeto JSON.")

    env = make_safe_jinja_env()
    tpl = DocxTemplate(input_path)
    declared = sorted(
        v for v in tpl.get_undeclared_template_variables(jinja_env=env)
        if VALID_VAR_RE.match(v)
    )

    context = {}
    for k, v in raw_ctx.items():
        if VALID_VAR_RE.match(str(k)) and v is not None:
            val_str = str(v).strip()
            if val_str != "":
                context[str(k)] = val_str

    unresolved = [v for v in declared if v not in context]

    tpl.render(context, jinja_env=env)
    tpl.save(output_path)

    return {
        "ok": True,
        "variables": declared,
        "unresolved_variables": unresolved,
    }


def main() -> int:
    try:
        if len(sys.argv) < 3:
            raise ValueError("Uso: docx_template.py <inspect|render> ...")

        mode = sys.argv[1]
        if mode == "inspect" and len(sys.argv) == 3:
            result = cmd_inspect(sys.argv[2])
        elif mode == "render" and len(sys.argv) == 5:
            result = cmd_render(sys.argv[2], sys.argv[3], sys.argv[4])
        else:
            raise ValueError("Argumentos inválidos.")

        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())