-- Where alerts go: a list of mail addresses, or a webhook signed with a
-- secret kept sealed.
CREATE TABLE alert_channels (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('email', 'webhook')),
    recipients  text[]      NOT NULL DEFAULT '{}',
    url         text        NOT NULL DEFAULT '',
    secret      bytea,
    language    text        NOT NULL DEFAULT 'fr' CHECK (language IN ('fr', 'en')),
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'email') = (cardinality(recipients) > 0 AND url = '' AND secret IS NULL)),
    CHECK ((kind = 'webhook') = (url <> '' AND secret IS NOT NULL))
);

CREATE UNIQUE INDEX alert_channels_name ON alert_channels (lower(name));

-- What to tell, about which machines, from which level of urgency.
CREATE TABLE alert_rules (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text        NOT NULL,
    channel_id  uuid        NOT NULL REFERENCES alert_channels (id),
    group_id    uuid        REFERENCES machine_groups (id) ON DELETE CASCADE,
    level       text        NOT NULL CHECK (level IN ('exploited', 'critical', 'high', 'medium', 'low')),
    events      text[]      NOT NULL CHECK (cardinality(events) > 0 AND events <@ ARRAY['vulnerability', 'regression', 'digest']),
    digest_at   timestamptz,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- What a rule already told: an alert is sent once.
CREATE TABLE alert_seen (
    rule_id uuid        NOT NULL REFERENCES alert_rules (id) ON DELETE CASCADE,
    key     text        NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, key)
);

-- Messages to send, kept as sent: the delivery log.
CREATE TABLE notifications (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    channel_id  uuid        NOT NULL REFERENCES alert_channels (id) ON DELETE CASCADE,
    rule_id     uuid        REFERENCES alert_rules (id) ON DELETE SET NULL,
    event       text        NOT NULL,
    subject     text        NOT NULL,
    body        text        NOT NULL,
    payload     jsonb       NOT NULL,
    status      text        NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'sending', 'sent', 'failed')),
    attempts    integer     NOT NULL DEFAULT 0,
    error       text        NOT NULL DEFAULT '',
    next_at     timestamptz NOT NULL DEFAULT now(),
    created_at  timestamptz NOT NULL DEFAULT now(),
    sent_at     timestamptz
);

CREATE INDEX notifications_due ON notifications (next_at) WHERE status IN ('queued', 'sending');
CREATE INDEX notifications_recent ON notifications (created_at DESC);
