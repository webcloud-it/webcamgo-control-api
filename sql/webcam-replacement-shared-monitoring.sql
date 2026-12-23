BEGIN;
SET LOCAL lock_timeout = '3s';

-- Private operations survive the removal of the temporary camera and its credentials.
ALTER TABLE webcam_replacement.monitor_samples
  DROP CONSTRAINT monitor_samples_instance_id_fkey,
  ADD CONSTRAINT monitor_samples_operation_fkey FOREIGN KEY (instance_id)
    REFERENCES webcam_replacement.operations(id);

CREATE TABLE webcam_replacement.monitor_settings (
  operation_id uuid PRIMARY KEY REFERENCES webcam_replacement.operations(id),
  settings jsonb NOT NULL DEFAULT '{}',
  armed_at timestamptz
);

CREATE TABLE webcam_replacement.status_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  operation_id uuid NOT NULL REFERENCES webcam_replacement.operations(id),
  revision integer NOT NULL,
  type text NOT NULL CHECK (type IN ('stream', 'snapshot', 'connectivity', 'mikrotik')),
  status text NOT NULL CHECK (status IN ('online', 'offline', 'stuck', 'na')),
  changed_on timestamptz NOT NULL,
  notified timestamptz,
  claimed_at timestamptz,
  meta jsonb,
  UNIQUE (operation_id, revision, type, changed_on)
);

-- Carry measured transitions forward without editing the legacy samples or dispatching them.
WITH sample_states AS (
  SELECT m.instance_id, m.revision, check_type, m.sampled_at,
    CASE value WHEN 'true'::jsonb THEN 'online' WHEN 'false'::jsonb THEN 'offline' END AS status
  FROM webcam_replacement.monitor_samples m
  CROSS JOIN LATERAL jsonb_each(m.checks) AS v(check_type, value)
  WHERE check_type IN ('stream','snapshot','connectivity','mikrotik') AND value IN ('true'::jsonb,'false'::jsonb)
), transitions AS (
  SELECT *, lag(status) OVER (PARTITION BY instance_id, revision, check_type ORDER BY sampled_at) AS previous
  FROM sample_states
)
INSERT INTO webcam_replacement.status_events (operation_id, revision, type, status, changed_on, meta)
SELECT instance_id, revision, check_type, status, sampled_at, '{"origin":"legacy_sample"}'
FROM transitions
WHERE status IS DISTINCT FROM previous
ON CONFLICT DO NOTHING;

CREATE FUNCTION webcam_replacement.record_operational_check(
  p_id uuid, p_revision integer, p_type text, p_status text, p_date timestamptz, p_meta jsonb
)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  latest webcam_replacement.status_events;
BEGIN
  PERFORM 1 FROM webcam_replacement.operations o
  JOIN webcam_replacement.test_instances t ON t.id = o.id
  WHERE o.id = p_id AND o.state = 'preparing' AND t.revision = p_revision FOR UPDATE OF o;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT * INTO latest FROM webcam_replacement.status_events
    WHERE operation_id = p_id AND revision = p_revision AND type = p_type ORDER BY changed_on DESC LIMIT 1;
  IF latest.status IS NOT DISTINCT FROM p_status OR latest.changed_on >= p_date THEN RETURN false; END IF;

  INSERT INTO webcam_replacement.status_events (operation_id, revision, type, status, changed_on, meta)
    VALUES (p_id, p_revision, p_type, p_status, p_date, p_meta);
  RETURN true;
END;
$$;

REVOKE ALL ON webcam_replacement.monitor_settings, webcam_replacement.status_events FROM PUBLIC;
REVOKE ALL ON FUNCTION webcam_replacement.record_operational_check(uuid, integer, text, text, timestamptz, jsonb) FROM PUBLIC;

CREATE FUNCTION webcam_replacement.save_monitor_settings(p_id uuid, p_revision integer, p_settings jsonb, p_enabled boolean)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  PERFORM 1 FROM webcam_replacement.operations o
  JOIN webcam_replacement.test_instances t ON t.id = o.id
  WHERE o.id = p_id AND o.state = 'preparing' AND t.revision = p_revision FOR UPDATE OF o;
  IF NOT FOUND THEN RAISE EXCEPTION 'Private monitoring revision no longer active'; END IF;
  INSERT INTO webcam_replacement.monitor_settings AS current (operation_id, settings, armed_at)
  VALUES (p_id, p_settings, CASE WHEN p_enabled THEN clock_timestamp() END)
  ON CONFLICT (operation_id) DO UPDATE SET settings = current.settings || excluded.settings,
    armed_at = CASE WHEN p_enabled IS FALSE THEN NULL
      WHEN p_enabled THEN coalesce(current.armed_at, excluded.armed_at) ELSE current.armed_at END;
END;
$$;
REVOKE ALL ON FUNCTION webcam_replacement.save_monitor_settings(uuid, integer, jsonb, boolean) FROM PUBLIC;

CREATE FUNCTION webcam_replacement.claim_monitor_notification(p_id uuid, p_revision integer, p_log uuid)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  PERFORM 1 FROM webcam_replacement.operations o
  JOIN webcam_replacement.test_instances t ON t.id = o.id
  WHERE o.id = p_id AND o.state = 'preparing' AND t.revision = p_revision FOR UPDATE OF o;
  IF NOT FOUND THEN RETURN false; END IF;

  UPDATE webcam_replacement.status_events e SET claimed_at = clock_timestamp()
  FROM webcam_replacement.monitor_settings m
  WHERE e.id = p_log AND e.operation_id = p_id AND e.revision = p_revision
    AND e.notified IS NULL AND (e.claimed_at IS NULL OR e.claimed_at < clock_timestamp() - interval '1 minute')
    AND m.operation_id = p_id AND m.armed_at <= e.changed_on
    AND coalesce((m.settings->>('status_' || e.type || '_check'))::boolean, true)
    AND NOT EXISTS (SELECT 1 FROM webcam_replacement.status_events newer
      WHERE newer.operation_id = p_id AND newer.revision = p_revision AND newer.type = e.type
        AND newer.changed_on > e.changed_on);
  RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION webcam_replacement.claim_monitor_notification(uuid, integer, uuid) FROM PUBLIC;
COMMIT;
