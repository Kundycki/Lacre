CREATE TABLE IF NOT EXISTS deadlines (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    case_id UUID NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed')),
    notified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_deadlines_tenant_due ON deadlines (tenant_id, due_at);
CREATE INDEX IF NOT EXISTS idx_deadlines_tenant_case ON deadlines (tenant_id, case_id);

ALTER TABLE deadlines ENABLE ROW LEVEL SECURITY;
ALTER TABLE deadlines FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_deadlines ON deadlines;
CREATE POLICY tenant_isolation_deadlines ON deadlines
    FOR SELECT
    USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid);

DROP POLICY IF EXISTS tenant_insert_deadlines ON deadlines;
CREATE POLICY tenant_insert_deadlines ON deadlines
    FOR INSERT
    WITH CHECK (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid);

DROP POLICY IF EXISTS tenant_update_deadlines ON deadlines;
CREATE POLICY tenant_update_deadlines ON deadlines
    FOR UPDATE
    USING (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
    WITH CHECK (tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid);

GRANT SELECT, INSERT, UPDATE ON deadlines TO boveda_app;