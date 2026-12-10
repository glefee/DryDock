-- The compliance score the fleet aims at, shown on the dashboard.
ALTER TABLE settings
    DROP CONSTRAINT settings_key_check,
    ADD CONSTRAINT settings_key_check CHECK (key IN ('webhook_private_networks', 'compliance_target'));
