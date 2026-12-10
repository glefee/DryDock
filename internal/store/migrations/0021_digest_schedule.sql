-- When the weekly digest of a rule goes out: an ISO day (1 is Monday), a
-- minute of the day and a time zone. Monday at 08:00 UTC by default.
ALTER TABLE alert_rules
    ADD COLUMN digest_day   smallint NOT NULL DEFAULT 1 CHECK (digest_day BETWEEN 1 AND 7),
    ADD COLUMN digest_start smallint NOT NULL DEFAULT 480 CHECK (digest_start BETWEEN 0 AND 1439),
    ADD COLUMN digest_zone  text     NOT NULL DEFAULT 'UTC' CHECK (length(digest_zone) BETWEEN 1 AND 64);
