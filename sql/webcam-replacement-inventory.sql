BEGIN;

CREATE TABLE webcam_replacement.inventory_updates (
  operation_id uuid PRIMARY KEY REFERENCES webcam_replacement.operations,
  serial text NOT NULL,
  address text,
  router text,
  lease uuid,
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  synced_at timestamptz
);
REVOKE ALL ON webcam_replacement.inventory_updates FROM PUBLIC;

CREATE FUNCTION webcam_replacement.enqueue_inventory_update()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO webcam_replacement.inventory_updates (operation_id, serial, address, router)
  SELECT o.id, o.live_checks->>'serial', split_part(coalesce(nullif(a.private_ip::text, ''), a.host), '/', 1),
    CASE WHEN a.mikrotik_vpn_cert IS DISTINCT FROM o.original->'access'->>'mikrotik_vpn_cert'
      THEN substring(a.mikrotik_vpn_cert from '^(wgo-m[0-9]+)\.vpn-certs\.webcamgo\.com$') END
  FROM webcam_replacement.operations o
  JOIN public.webcams2 w ON w.id = o.webcam_id
  JOIN public.webcam_details d ON d.id = w.webcam_details_id
  JOIN public.webcam_access a ON a.id = d.webcam_access_id
  WHERE o.id = NEW.operation_id AND o.state = 'completed' AND o.live_checks->>'serial' IS NOT NULL
  ON CONFLICT (operation_id) DO NOTHING;
  RETURN NEW;
END;
$$;

CREATE TRIGGER enqueue_inventory_update AFTER UPDATE OF phase ON webcam_replacement.cutovers
FOR EACH ROW WHEN (OLD.phase <> NEW.phase AND NEW.phase = 'completed')
EXECUTE PROCEDURE webcam_replacement.enqueue_inventory_update();

CREATE FUNCTION webcam_replacement.claim_inventory_update(p_id uuid, p_lease uuid)
RETURNS TABLE (serial text, address text, router text, lease uuid) LANGUAGE sql SET search_path = pg_catalog AS $$
  UPDATE webcam_replacement.inventory_updates i
    SET lease = p_lease, next_attempt_at = clock_timestamp() + interval '5 minutes'
  WHERE i.operation_id = p_id AND i.synced_at IS NULL AND i.next_attempt_at <= clock_timestamp()
    AND EXISTS (SELECT 1 FROM webcam_replacement.cutovers c
      WHERE c.operation_id = i.operation_id AND c.phase = 'completed')
  RETURNING i.serial, i.address, i.router, i.lease
$$;

REVOKE ALL ON FUNCTION webcam_replacement.enqueue_inventory_update() FROM PUBLIC;
REVOKE ALL ON FUNCTION webcam_replacement.claim_inventory_update(uuid, uuid) FROM PUBLIC;
COMMIT;
