BEGIN;

ALTER TABLE documents
    RENAME COLUMN original_name TO filename;

ALTER TABLE documents
    RENAME COLUMN sha256_hex TO sha256_plaintext;

ALTER TABLE documents
    ALTER COLUMN storage_key DROP NOT NULL,
    ALTER COLUMN wrapped_dek TYPE text USING encode(wrapped_dek, 'hex'),
    ALTER COLUMN nonce DROP NOT NULL;

ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS dek_nonce text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS dek_tag   text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS doc_nonce text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS doc_tag   text NOT NULL DEFAULT '';

ALTER TABLE documents
    ALTER COLUMN dek_nonce DROP DEFAULT,
    ALTER COLUMN dek_tag   DROP DEFAULT,
    ALTER COLUMN doc_nonce DROP DEFAULT,
    ALTER COLUMN doc_tag   DROP DEFAULT;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE documents TO boveda_app;

DROP POLICY IF EXISTS tenant_update_documents ON documents;
CREATE POLICY tenant_update_documents ON documents
    FOR UPDATE
    USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
    WITH CHECK (tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid);

DROP POLICY IF EXISTS tenant_delete_documents ON documents;
CREATE POLICY tenant_delete_documents ON documents
    FOR DELETE
    USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid);

COMMIT;
