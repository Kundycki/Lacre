CREATE OR REPLACE FUNCTION fetch_due_deadlines_for_worker(p_hours INT)
RETURNS TABLE (
    deadline_id UUID,
    tenant_id UUID,
    title TEXT,
    due_at TIMESTAMPTZ,
    case_title TEXT,
    recipient_email TEXT
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT
        d.id,
        d.tenant_id,
        d.title,
        d.due_at,
        c.title,
        COALESCE(u.email, '')
    FROM deadlines d
    JOIN cases c ON c.id = d.case_id
    LEFT JOIN users u ON u.id = d.created_by
    WHERE d.status = 'pending'
      AND d.notified_at IS NULL
      AND d.due_at <= now() + make_interval(hours => p_hours)
    ORDER BY d.due_at ASC
    LIMIT 100;
$$;

REVOKE ALL ON FUNCTION fetch_due_deadlines_for_worker(INT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fetch_due_deadlines_for_worker(INT) TO boveda_app;