BEGIN;
SET LOCAL lock_timeout = '3s';

CREATE TABLE webcam_replacement.traffic_archive (
  id uuid PRIMARY KEY,
  operation_id uuid NOT NULL REFERENCES webcam_replacement.operations(id),
  interface_name text NOT NULL,
  rx_bytes bigint NOT NULL,
  tx_bytes bigint NOT NULL,
  logged_at timestamptz NOT NULL
);
CREATE INDEX ON webcam_replacement.traffic_archive (operation_id, logged_at DESC);
REVOKE ALL ON webcam_replacement.traffic_archive FROM PUBLIC;

-- Retain historical counters and make them available to the ordinary traffic charts.
INSERT INTO public.mikrotik_traffic_logs (webcam_access_id, interface_name, rx_bytes, tx_bytes, logged_at)
SELECT t.id, counter.interface, counter.rx_bytes, counter.tx_bytes, m.sampled_at
FROM webcam_replacement.monitor_samples m
JOIN webcam_replacement.test_instances t ON t.id = m.instance_id
JOIN public.webcam_access a ON a.id = t.id AND a.host = 'replacement-' || t.id::text || '.invalid'
CROSS JOIN LATERAL jsonb_to_recordset(m.traffic) AS counter(interface text, rx_bytes bigint, tx_bytes bigint)
WHERE t.revision = m.revision AND counter.interface IS NOT NULL
  AND counter.rx_bytes >= 0 AND counter.tx_bytes >= 0
  AND NOT EXISTS (SELECT 1 FROM public.mikrotik_traffic_logs l WHERE l.webcam_access_id = t.id
    AND l.interface_name = counter.interface AND l.logged_at = m.sampled_at);

CREATE FUNCTION webcam_replacement.archive_test_traffic()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO webcam_replacement.traffic_archive (id, operation_id, interface_name, rx_bytes, tx_bytes, logged_at)
  SELECT l.id, o.id, l.interface_name, l.rx_bytes, l.tx_bytes, l.logged_at
  FROM public.mikrotik_traffic_logs l JOIN webcam_replacement.operations o ON o.id = l.webcam_access_id
  WHERE l.webcam_access_id = OLD.id
  ON CONFLICT (id) DO NOTHING;
  RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION webcam_replacement.archive_test_traffic() FROM PUBLIC;

-- Only staged access records can match; deleting regular access retains its current behavior.
CREATE TRIGGER archive_replacement_traffic BEFORE DELETE ON public.webcam_access
  FOR EACH ROW WHEN (OLD.host = 'replacement-' || OLD.id::text || '.invalid')
  EXECUTE FUNCTION webcam_replacement.archive_test_traffic();

COMMIT;
