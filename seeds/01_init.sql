-- Database schema initialization and idempotent seed data
-- Executed automatically by PostgreSQL via /docker-entrypoint-initdb.d

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255),
    name VARCHAR(255) NOT NULL,
    role VARCHAR(50) NOT NULL DEFAULT 'user',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(50) NOT NULL,
    provider_user_id VARCHAR(255) NOT NULL,
    CONSTRAINT uq_auth_providers_provider_user_id UNIQUE (provider, provider_user_id)
);

CREATE INDEX IF NOT EXISTS idx_auth_providers_user_id ON auth_providers(user_id);

-- Idempotent seed accounts (passwords hashed with bcrypt cost factor 12; credentials in submission.json)
INSERT INTO users (email, password_hash, name, role)
VALUES
    (
        'admin@example.com',
        '$2b$12$kWTQxbHFBMk2Yru/iVgs9eJgBEiFDNlEsa0ptasgcMveA84qva56.',
        'Admin User',
        'admin'
    ),
    (
        'user@example.com',
        '$2b$12$gofOwrjS8Dt33QJLKB2Rju1exfpHjn2krMbDI3NkZNynmlHpfPLiO',
        'Regular User',
        'user'
    )
ON CONFLICT (email) DO NOTHING;
