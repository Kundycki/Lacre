BEGIN;

-- 1. Estado visible para el cliente en expedientes y visibilidad por documento (Item 16)
ALTER TABLE cases
    ADD COLUMN IF NOT EXISTS client_status_note text NOT NULL DEFAULT 'En tramite';

ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS client_visible boolean NOT NULL DEFAULT false;

-- 2. Enlaces magicos temporales para Portal de Cliente (Item 16)
CREATE TABLE IF NOT EXISTS case_magic_links (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    token_hash text NOT NULL UNIQUE,
    client_name text NOT NULL DEFAULT '',
    client_dni text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    last_accessed_at timestamptz,
    access_count bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_case_magic_links_case
    ON case_magic_links (case_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_documents_client_visible
    ON documents (case_id)
    WHERE client_visible = true;

-- 3. Plantillas de escritos cifradas con envelope encryption (Item 18)
CREATE TABLE IF NOT EXISTS document_templates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    created_by uuid REFERENCES users(id) ON DELETE SET NULL,
    title text NOT NULL,
    category text NOT NULL DEFAULT 'General',
    sha256_plaintext text NOT NULL,
    wrapped_dek text NOT NULL,
    dek_nonce text NOT NULL,
    dek_tag text NOT NULL,
    doc_nonce text NOT NULL,
    doc_tag text NOT NULL,
    ciphertext_hex text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_document_templates_tenant
    ON document_templates (tenant_id, updated_at DESC);

-- 4. Aislamiento multi-tenant con RLS
ALTER TABLE case_magic_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_templates ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS magic_links_tenant_isolation ON case_magic_links;
CREATE POLICY magic_links_tenant_isolation ON case_magic_links
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS templates_tenant_isolation ON document_templates;
CREATE POLICY templates_tenant_isolation ON document_templates
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- 5. Resolucion segura de Magic Link publico sin exponer otros estudios
CREATE OR REPLACE FUNCTION resolve_magic_link_by_hash(p_token_hash text)
RETURNS TABLE (
    link_id uuid,
    tenant_id uuid,
    case_id uuid,
    client_name text,
    client_dni text,
    expires_at timestamptz
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT id, tenant_id, case_id, client_name, client_dni, expires_at
    FROM case_magic_links
    WHERE token_hash = p_token_hash
      AND revoked_at IS NULL
      AND expires_at > now()
    LIMIT 1;
$$;

-- 6. Permisos para el rol de aplicacion (boveda_app)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'boveda_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON case_magic_links TO boveda_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON document_templates TO boveda_app;
        GRANT EXECUTE ON FUNCTION resolve_magic_link_by_hash(text) TO boveda_app;
    END IF;
END
$$;

COMMIT;
