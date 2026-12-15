CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_bytes BIGINT NOT NULL,
    sha256_plaintext CHAR(64) NOT NULL,
    wrapped_dek TEXT NOT NULL,
    dek_nonce CHAR(24) NOT NULL,
    dek_tag CHAR(32) NOT NULL,
    doc_nonce CHAR(24) NOT NULL,
    doc_tag CHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_documents_tenant_case ON documents (tenant_id, case_id);

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_documents ON documents;
CREATE POLICY tenant_isolation_documents ON documents
    FOR SELECT
    USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid);

DROP POLICY IF EXISTS tenant_insert_documents ON documents;
CREATE POLICY tenant_insert_documents ON documents
    FOR INSERT
    WITH CHECK (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid);

GRANT SELECT, INSERT ON documents TO boveda_app;