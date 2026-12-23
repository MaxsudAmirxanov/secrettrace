-- Stage 10 (alerts): delivery of alerts to webhook and Telegram, per channel.
--
-- `secrettrace-server notify` claims due alerts here (retry_at is the claim lease and the
-- retry time), sends them and records how many occurrences each channel has seen, so a
-- repeat is sent only when the alert has new occurrences and the repeat interval passed.
-- Only fixed error categories are kept: never response bodies, URLs or tokens.
--
-- Channels come from the notifier's environment (URL, chat id; secrets as Docker secret
-- files), not from the database: whoever can write to the database or the API cannot
-- redirect alerts to an endpoint of their choosing. The never-used outbox draft of 0001
-- (notification_channels, alert_deliveries by channel_id) is replaced.
DROP TABLE alert_deliveries;
DROP TABLE notification_channels;

CREATE TABLE alert_deliveries (
    alert_id              uuid NOT NULL REFERENCES alerts ON DELETE CASCADE,
    channel               text NOT NULL CHECK (channel IN ('webhook', 'telegram')),
    delivered_occurrences int NOT NULL DEFAULT 0,
    delivered_at          timestamptz,
    attempts              int NOT NULL DEFAULT 0,
    retry_at              timestamptz,
    last_error            text CHECK (char_length(last_error) <= 64),
    PRIMARY KEY (alert_id, channel)
);

-- The notifier scans open alerts by last change.
CREATE INDEX alerts_open_updated_idx ON alerts (updated_at) WHERE status = 'open';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'st_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON alert_deliveries TO st_app;
    ELSE
        RAISE WARNING 'role st_app does not exist; runtime grants skipped';
    END IF;
END
$$;
