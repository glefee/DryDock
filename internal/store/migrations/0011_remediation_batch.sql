-- Remediations prepared together for the machines of a group share a batch.
ALTER TABLE remediations ADD COLUMN batch_id uuid;

CREATE INDEX remediations_batch ON remediations (batch_id, created_at) WHERE batch_id IS NOT NULL;
