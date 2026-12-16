-- 007_ethical_wall_and_breakglass.sql
-- Titularidad de expedientes (Ethical Wall), permisos temporales/hasta cierre,
-- auditoría de autoría en documentos y acceso de emergencia (Break-Glass 24h).

-- 1. Titularidad y estado en expedientes
ALTER TABLE cases
    ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES users(id),
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ;

-- Asignar expedientes existentes al primer admin (o usuario más antiguo) del mismo estudio
UPDATE cases c
SET owner_id = (
    SELECT u.id
    FROM users u
    WHERE u.tenant_id = c.tenant_id
    ORDER BY (u.role = 'admin') DESC, u.created_at ASC
    LIMIT 1
)
WHERE c.owner_id IS NULL;

ALTER TABLE cases
    ALTER COLUMN owner_id SET NOT NULL;

-- 2. Autoría en documentos (para permitir edición/borrado solo al visitante sobre sus propios aportes)
ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS uploaded_by UUID REFERENCES users(id);

UPDATE documents d
SET uploaded_by = c.owner_id
FROM cases c
WHERE d.case_id = c.id
  AND d.uploaded_by IS NULL;

-- 3. Permisos explícitos otorgados por el Propietario (Observador / Editor)
CREATE TABLE IF NOT EXISTS case_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    grantee_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    granted_by UUID NOT NULL REFERENCES users(id),
    access_level TEXT NOT NULL CHECK (access_level IN ('viewer', 'editor')),
    grant_type TEXT NOT NULL CHECK (grant_type IN ('temporary', 'until_closed')),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (grant_type = 'temporary' AND expires_at IS NOT NULL) OR
        (grant_type = 'until_closed' AND expires_at IS NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_case_permissions_lookup
    ON case_permissions (tenant_id, case_id, grantee_id)
    WHERE revoked_at IS NULL;

-- 4. Modo Emergencia (Break-Glass) con motivo obligatorio y caducidad automática
CREATE TABLE IF NOT EXISTS case_emergency_access (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    admin_id UUID NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
    expires_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_case_emergency_active
    ON case_emergency_access (tenant_id, case_id, admin_id)
    WHERE ended_at IS NULL;

-- 5. RLS estricto por estudio en las nuevas tablas
ALTER TABLE case_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_permissions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_case_permissions ON case_permissions;
CREATE POLICY tenant_isolation_case_permissions ON case_permissions
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

ALTER TABLE case_emergency_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_emergency_access FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_case_emergency ON case_emergency_access;
CREATE POLICY tenant_isolation_case_emergency ON case_emergency_access
    USING (tenant_id = current_setting('app.current_tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true)::uuid);

-- 6. Función auxiliar para resolver el rol efectivo de un usuario sobre un expediente
-- (Corre bajo RLS del tenant activo; nunca saltea aislamiento multi-tenant)
CREATE OR REPLACE FUNCTION resolve_case_access(p_case_id UUID, p_user_id UUID)
RETURNS TEXT
LANGUAGE sql
STABLE
AS $$
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM cases c
            WHERE c.id = p_case_id AND c.owner_id = p_user_id
        ) THEN 'owner'

        WHEN EXISTS (
            SELECT 1 FROM case_emergency_access e
            WHERE e.case_id = p_case_id
              AND e.admin_id = p_user_id
              AND e.ended_at IS NULL
              AND e.expires_at > now()
        ) THEN 'emergency_owner'

        WHEN EXISTS (
            SELECT 1
            FROM case_permissions p
            JOIN cases c ON c.id = p.case_id
            WHERE p.case_id = p_case_id
              AND p.grantee_id = p_user_id
              AND p.access_level = 'editor'
              AND p.revoked_at IS NULL
              AND (
                  (p.grant_type = 'until_closed' AND c.status = 'open') OR
                  (p.grant_type = 'temporary' AND p.expires_at > now())
              )
        ) THEN 'editor'

        WHEN EXISTS (
            SELECT 1
            FROM case_permissions p
            JOIN cases c ON c.id = p.case_id
            WHERE p.case_id = p_case_id
              AND p.grantee_id = p_user_id
              AND p.access_level = 'viewer'
              AND p.revoked_at IS NULL
              AND (
                  (p.grant_type = 'until_closed' AND c.status = 'open') OR
                  (p.grant_type = 'temporary' AND p.expires_at > now())
              )
        ) THEN 'viewer'

        ELSE 'none'
    END;
$$;

-- 7. Permisos para el rol de aplicación (incluye UPDATE en users para cambio de contraseña
--    y UPDATE/DELETE en documents para aportes propios del visitante/propietario)
GRANT SELECT, INSERT, UPDATE ON case_permissions TO boveda_app;
GRANT SELECT, INSERT, UPDATE ON case_emergency_access TO boveda_app;
GRANT UPDATE ON cases TO boveda_app;
GRANT UPDATE ON users TO boveda_app;
GRANT UPDATE, DELETE ON documents TO boveda_app;
GRANT EXECUTE ON FUNCTION resolve_case_access(UUID, UUID) TO boveda_app;