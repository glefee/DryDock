-- A machine reachable only through another one names it: Drydock opens its
-- SSH connection through that jump host, which only relays it.
ALTER TABLE machines
    ADD COLUMN jump_host_id uuid REFERENCES machines (id),
    ADD CONSTRAINT machines_jump_host CHECK (jump_host_id <> id);

CREATE INDEX machines_jump_host ON machines (jump_host_id) WHERE jump_host_id IS NOT NULL;
