-- A virtual machine may name the machine that hosts it and its domain there:
-- Drydock then snapshots it before a remediation is applied.
ALTER TABLE machines
    ADD COLUMN hypervisor_id     uuid REFERENCES machines (id),
    ADD COLUMN hypervisor_domain text NOT NULL DEFAULT '',
    ADD CONSTRAINT machines_hypervisor CHECK ((hypervisor_id IS NULL) = (hypervisor_domain = '') AND hypervisor_id <> id);

-- Name of the snapshot taken before an application, empty without one.
ALTER TABLE jobs ADD COLUMN snapshot text NOT NULL DEFAULT '';
