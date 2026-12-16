-- 008_user_profile.sql
-- Campos opcionales de perfil (nombre completo y foto de perfil en data URL).

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS full_name TEXT,
    ADD COLUMN IF NOT EXISTS avatar_data TEXT;