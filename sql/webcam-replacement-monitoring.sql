BEGIN;
SET LOCAL lock_timeout = '3s';

CREATE TABLE webcam_replacement.monitor_samples (
  instance_id uuid NOT NULL REFERENCES webcam_replacement.test_instances ON DELETE CASCADE,
  revision integer NOT NULL,
  sampled_at timestamptz NOT NULL,
  checks jsonb NOT NULL,
  traffic jsonb NOT NULL,
  PRIMARY KEY (instance_id, revision, sampled_at)
);

REVOKE ALL ON webcam_replacement.monitor_samples FROM PUBLIC;

CREATE FUNCTION webcam_replacement.record_monitor_sample(
  p_id uuid, p_revision integer, p_at timestamptz, p_checks jsonb, p_traffic jsonb
) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO webcam_replacement.monitor_samples
    SELECT t.id, t.revision, p_at, p_checks, p_traffic
    FROM webcam_replacement.test_instances t
    JOIN webcam_replacement.operations o ON o.id = t.id
    WHERE t.id = p_id AND t.revision = p_revision AND o.state = 'preparing'
    ON CONFLICT DO NOTHING;
  DELETE FROM webcam_replacement.monitor_samples
    WHERE instance_id = p_id AND sampled_at < clock_timestamp() - interval '7 days';
END;
$$;

REVOKE ALL ON FUNCTION webcam_replacement.record_monitor_sample(uuid, integer, timestamptz, jsonb, jsonb) FROM PUBLIC;

COMMIT;
