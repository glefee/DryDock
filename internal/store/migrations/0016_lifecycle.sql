-- What the last collection said about reboots; NULL when the machine cannot tell.
ALTER TABLE machines
    ADD COLUMN reboot_required  boolean,
    ADD COLUMN reboot_packages  text[] NOT NULL DEFAULT '{}',
    ADD COLUMN restart_services text[];

-- Support dates of the distribution releases present in the fleet.
CREATE TABLE eol_cycles (
    product        text NOT NULL,
    cycle          text NOT NULL,
    eol            date,
    active_support date,
    latest         text NOT NULL DEFAULT '',
    PRIMARY KEY (product, cycle)
);
