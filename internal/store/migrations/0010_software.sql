-- What the last collection found on each machine: the current state, no history.
ALTER TABLE machines
    ADD COLUMN software_at       timestamptz,
    ADD COLUMN software_tried_at timestamptz,
    ADD COLUMN software_error    text NOT NULL DEFAULT '',
    ADD COLUMN os_id             text NOT NULL DEFAULT '';

CREATE TABLE machine_packages (
    machine_id uuid    NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    manager    text    NOT NULL,
    name       text    NOT NULL,
    epoch      integer NOT NULL,
    version    text    NOT NULL,
    release    text    NOT NULL,
    arch       text    NOT NULL,
    source     text    NOT NULL
);

CREATE INDEX machine_packages_machine ON machine_packages (machine_id, name);
CREATE INDEX machine_packages_name ON machine_packages (lower(name) text_pattern_ops);

CREATE TABLE machine_services (
    machine_id uuid    NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    name       text    NOT NULL,
    running    boolean NOT NULL,
    enabled    boolean NOT NULL,
    PRIMARY KEY (machine_id, name)
);

CREATE TABLE machine_stacks (
    machine_id uuid    NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    stack      text    NOT NULL,
    name       text    NOT NULL,
    version    text    NOT NULL,
    running    boolean NOT NULL,
    PRIMARY KEY (machine_id, stack)
);

CREATE TABLE machine_containers (
    machine_id   uuid    NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    position     integer NOT NULL,
    engine       text    NOT NULL,
    container_id text    NOT NULL,
    name         text    NOT NULL,
    image        text    NOT NULL,
    state        text    NOT NULL,
    PRIMARY KEY (machine_id, position)
);

CREATE TABLE machine_images (
    machine_id uuid    NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    position   integer NOT NULL,
    engine     text    NOT NULL,
    image_id   text    NOT NULL,
    repository text    NOT NULL,
    tag        text    NOT NULL,
    digest     text    NOT NULL,
    PRIMARY KEY (machine_id, position)
);
