#!/usr/bin/env bash
set -euo pipefail

# Configuración (podés pisar estas variables por entorno o en un .env)
BACKUP_DIR="${BACKUP_DIR:-./backups}"
PG_CONTAINER="${PG_CONTAINER:-boveda_pg}"
PG_USER="${PG_USER:-boveda_user}"
PG_DB="${PG_DB:-boveda_db}"
VAULT_STORAGE_DIR="${VAULT_STORAGE_DIR:-./backend/vault_storage}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
# Opcional: remoto rclone para copia fuera del servidor (ej: r2:lacre-backups)
RCLONE_REMOTE="${RCLONE_REMOTE:-}"

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
WORKDIR="${BACKUP_DIR}/${TIMESTAMP}"
mkdir -p "${WORKDIR}"

echo "[$(date -Iseconds)] Iniciando backup de Lacre..."

# 1. Dump de PostgreSQL en formato custom (comprimido y restaurable con pg_restore)
docker exec "${PG_CONTAINER}" pg_dump -U "${PG_USER}" -d "${PG_DB}" -Fc \
  > "${WORKDIR}/${PG_DB}.dump"

# 2. Empaquetado de la bóveda de archivos ya cifrados en disco
if [ -d "${VAULT_STORAGE_DIR}" ]; then
  tar -czf "${WORKDIR}/storage.tar.gz" -C "${VAULT_STORAGE_DIR}" .
else
  echo "AVISO: no existe ${VAULT_STORAGE_DIR}, se omite storage.tar.gz" >&2
fi

# 3. Checksum para verificar integridad del paquete
cd "${WORKDIR}" && sha256sum boveda_db.dump $([ -f "${WORKDIR}/storage.tar.gz" ] && echo storage.tar.gz) > "${WORKDIR}/SHA256SUMS.txt"

# 4. Empaquetado final del snapshot diario
ARCHIVE="${BACKUP_DIR}/lacre_backup_${TIMESTAMP}.tar.gz"
tar -czf "${ARCHIVE}" -C "${BACKUP_DIR}" "${TIMESTAMP}"
rm -rf "${WORKDIR}"

# 5. Subida opcional fuera del servidor (recomendado en producción)
if [ -n "${RCLONE_REMOTE}" ] && command -v rclone >/dev/null 2>&1; then
  echo "[$(date -Iseconds)] Subiendo backup a ${RCLONE_REMOTE}..."
  rclone copy "${ARCHIVE}" "${RCLONE_REMOTE}"
fi

# 6. Limpieza de snapshots locales viejos
find "${BACKUP_DIR}" -maxdepth 1 -name "lacre_backup_*.tar.gz" -mtime +"${RETENTION_DAYS}" -delete

echo "[$(date -Iseconds)] Backup completado: ${ARCHIVE}"
