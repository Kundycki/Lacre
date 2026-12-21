BEGIN;

ALTER TABLE document_templates
  ADD COLUMN IF NOT EXISTS format text NOT NULL DEFAULT 'text'
    CHECK (format IN ('text', 'docx')),
  ADD COLUMN IF NOT EXISTS original_filename text,
  ADD COLUMN IF NOT EXISTS mime_type text NOT NULL DEFAULT 'text/plain; charset=utf-8',
  ADD COLUMN IF NOT EXISTS detected_variables jsonb NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_document_templates_tenant_format
  ON document_templates (tenant_id, format);

COMMIT;
