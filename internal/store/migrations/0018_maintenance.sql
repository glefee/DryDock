-- A maintenance window of a group: the days of the week (1 Monday to 7
-- Sunday), the start in minutes after midnight and the length, in the
-- time zone given. A machine in a group that has windows is changed only
-- during one of them.
CREATE TABLE maintenance_windows (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id   uuid        NOT NULL REFERENCES machine_groups (id) ON DELETE CASCADE,
    days       integer[]   NOT NULL,
    start      integer     NOT NULL CHECK (start BETWEEN 0 AND 1439),
    duration   integer     NOT NULL CHECK (duration BETWEEN 15 AND 1440),
    time_zone  text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (cardinality(days) BETWEEN 1 AND 7 AND days <@ ARRAY[1, 2, 3, 4, 5, 6, 7])
);

CREATE INDEX maintenance_windows_group ON maintenance_windows (group_id);
