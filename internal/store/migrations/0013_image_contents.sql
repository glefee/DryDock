-- Rootless containers and images belong to an account; '' stands for root.
ALTER TABLE machine_containers ADD COLUMN owner text NOT NULL DEFAULT '';
ALTER TABLE machine_images ADD COLUMN owner text NOT NULL DEFAULT '';

-- What a machine says is inside one of its images. Kept per machine: an
-- image identifier named by another machine proves nothing about its content.
CREATE TABLE machine_image_contents (
    machine_id uuid NOT NULL REFERENCES machines (id) ON DELETE CASCADE,
    image_id   text NOT NULL,
    os_id      text NOT NULL,
    os_version text NOT NULL,
    PRIMARY KEY (machine_id, image_id)
);

CREATE TABLE machine_image_packages (
    machine_id uuid    NOT NULL,
    image_id   text    NOT NULL,
    manager    text    NOT NULL,
    name       text    NOT NULL,
    epoch      integer NOT NULL,
    version    text    NOT NULL,
    arch       text    NOT NULL,
    source     text    NOT NULL,
    FOREIGN KEY (machine_id, image_id) REFERENCES machine_image_contents (machine_id, image_id) ON DELETE CASCADE
);

CREATE INDEX machine_image_packages_image ON machine_image_packages (machine_id, image_id, name);
