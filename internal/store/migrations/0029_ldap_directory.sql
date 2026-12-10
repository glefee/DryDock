-- The LDAP directory set from the console. bind_password is sealed.
CREATE TABLE ldap_directory (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    singleton       boolean     NOT NULL DEFAULT true UNIQUE CHECK (singleton),
    urls            text[]      NOT NULL,
    ca_pem          text        NOT NULL DEFAULT '',
    bind_dn         text        NOT NULL,
    bind_password   bytea       NOT NULL,
    user_base       text        NOT NULL,
    user_attr       text        NOT NULL,
    user_filter     text        NOT NULL DEFAULT '',
    group_mode      text        NOT NULL CHECK (group_mode IN ('memberof', 'member')),
    group_base      text        NOT NULL DEFAULT '',
    admin_group     text        NOT NULL DEFAULT '',
    operator_group  text        NOT NULL DEFAULT '',
    viewer_group    text        NOT NULL DEFAULT '',
    updated_by      text        NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- A local account whose password the directory checks; its role comes from
-- its groups, and its second factor from Drydock.
ALTER TABLE users ADD COLUMN from_directory boolean NOT NULL DEFAULT false;
