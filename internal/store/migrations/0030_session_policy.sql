-- How long sessions last, for every sign-in method. The bounds are the
-- floors the console cannot relax.
CREATE TABLE session_policy (
    singleton   boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    lifetime    interval    NOT NULL CHECK (lifetime BETWEEN interval '1 hour' AND interval '12 hours'),
    idle        interval    NOT NULL CHECK (idle BETWEEN interval '5 minutes' AND interval '120 minutes'),
    updated_by  text        NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now()
);

INSERT INTO session_policy (lifetime, idle) VALUES (interval '8 hours', interval '30 minutes');
