-- 015_holidays.sql: Feriados nacionales, provinciales y ferias judiciales (con RLS por tenant)

CREATE TABLE IF NOT EXISTS holidays (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NULL REFERENCES tenants(id) ON DELETE CASCADE,
    holiday_date DATE NOT NULL,
    name TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'national'
        CHECK (scope IN ('national', 'provincial', 'judicial_recess', 'custom')),
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_holidays_global_date
    ON holidays (holiday_date) WHERE tenant_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_holidays_tenant_date
    ON holidays (tenant_id, holiday_date) WHERE tenant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_holidays_date
    ON holidays (holiday_date);

ALTER TABLE holidays ENABLE ROW LEVEL SECURITY;
ALTER TABLE holidays FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS holidays_select_policy ON holidays;
CREATE POLICY holidays_select_policy ON holidays
    FOR SELECT
    USING (
        tenant_id IS NULL
        OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    );

DROP POLICY IF EXISTS holidays_write_policy ON holidays;
CREATE POLICY holidays_write_policy ON holidays
    FOR ALL
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON holidays TO boveda_app;

-- Feriados nacionales inamovibles base (Argentina 2026-2027)
INSERT INTO holidays (tenant_id, holiday_date, name, scope) VALUES
    (NULL, '2026-01-01', 'Ano Nuevo', 'national'),
    (NULL, '2026-03-24', 'Dia Nacional de la Memoria por la Verdad y la Justicia', 'national'),
    (NULL, '2026-04-02', 'Dia del Veterano y de los Caidos en la Guerra de Malvinas', 'national'),
    (NULL, '2026-05-01', 'Dia del Trabajador', 'national'),
    (NULL, '2026-05-25', 'Dia de la Revolucion de Mayo', 'national'),
    (NULL, '2026-06-20', 'Paso a la Inmortalidad del Gral. Manuel Belgrano', 'national'),
    (NULL, '2026-07-09', 'Dia de la Independencia', 'national'),
    (NULL, '2026-12-08', 'Inmaculada Concepcion de Maria', 'national'),
    (NULL, '2026-12-25', 'Navidad', 'national'),
    (NULL, '2027-01-01', 'Ano Nuevo', 'national'),
    (NULL, '2027-03-24', 'Dia Nacional de la Memoria por la Verdad y la Justicia', 'national'),
    (NULL, '2027-04-02', 'Dia del Veterano y de los Caidos en la Guerra de Malvinas', 'national'),
    (NULL, '2027-05-01', 'Dia del Trabajador', 'national'),
    (NULL, '2027-05-25', 'Dia de la Revolucion de Mayo', 'national'),
    (NULL, '2027-06-20', 'Paso a la Inmortalidad del Gral. Manuel Belgrano', 'national'),
    (NULL, '2027-07-09', 'Dia de la Independencia', 'national'),
    (NULL, '2027-12-08', 'Inmaculada Concepcion de Maria', 'national'),
    (NULL, '2027-12-25', 'Navidad', 'national')
ON CONFLICT DO NOTHING;
