-- every_hours is how often the assigned profile is evaluated; NULL means on request only.
ALTER TABLE machines
    ADD COLUMN every_hours integer,
    ADD CONSTRAINT machines_every_hours CHECK (every_hours IS NULL OR (every_hours BETWEEN 1 AND 8760 AND baseline_id IS NOT NULL));

ALTER TABLE machine_groups
    ADD COLUMN every_hours integer,
    ADD CONSTRAINT machine_groups_every_hours CHECK (every_hours IS NULL OR (every_hours BETWEEN 1 AND 8760 AND baseline_id IS NOT NULL));
