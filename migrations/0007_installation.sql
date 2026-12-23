-- Per-installation digest salt (public: clients fetch it through GET /api/v1/config).
--
-- digest = SHA-256("secrettrace/v2\0" || salt || canonical). Without it every installation
-- shares one digest space, so one precomputed dictionary works against all of them.
--
-- An installation that already has registered secrets keeps the legacy, unsalted digest
-- (empty salt): its fingerprints cannot be recomputed without the secret values. New
-- installations get 16 random bytes.
CREATE TABLE installation (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    digest_salt bytea NOT NULL CHECK (octet_length(digest_salt) IN (0, 16)),
    created_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO installation (digest_salt)
SELECT CASE
    WHEN EXISTS (SELECT 1 FROM secrets) THEN ''::bytea
    -- Two v4 UUIDs (244 random bits) hashed down to 16 bytes; no pgcrypto needed.
    ELSE substring(sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8')) FROM 1 FOR 16)
END;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'st_app') THEN
        -- Read-only for the runtime: changing the salt would orphan every fingerprint.
        GRANT SELECT ON installation TO st_app;
    ELSE
        RAISE WARNING 'role st_app does not exist; runtime grants skipped';
    END IF;
END
$$;
