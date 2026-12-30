#!/usr/bin/env python3
"""
Empaqueta un directorio temporal en un archivo ZIP comprimido (ZIP_DEFLATED).

Uso:
    python3 export_zip.py <staging_dir> <output.zip>
"""

import os
import sys
import zipfile


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Uso: export_zip.py <staging_dir> <output.zip>\n")
        return 2

    staging_dir, out_zip = sys.argv[1], sys.argv[2]
    try:
        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, _, files in os.walk(staging_dir):
                files.sort()
                for fname in files:
                    full_path = os.path.join(root, fname)
                    rel_path = os.path.relpath(full_path, staging_dir)
                    zf.write(full_path, arcname=rel_path)
        return 0
    except Exception as exc:
        sys.stderr.write(f"Error generando ZIP de expediente: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())