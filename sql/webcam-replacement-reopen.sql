BEGIN;

-- No passwords, camera configuration or HLS URLs are copied into this history.
CREATE TABLE webcam_replacement.attempt_history (
  operation_id uuid NOT NULL REFERENCES webcam_replacement.operations(id),
  started_at timestamptz NOT NULL,
  restored_at timestamptz NOT NULL,
  phase text NOT NULL,
  failure text,
  detail text,
  revision integer NOT NULL,
  reopened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  reopened_by text NOT NULL,
  PRIMARY KEY (operation_id, started_at)
);
REVOKE ALL ON webcam_replacement.attempt_history FROM PUBLIC;

CREATE FUNCTION webcam_replacement.reopen_test(
  p_id uuid, p_token uuid, p_revision integer, p_started timestamptz, p_actor text
) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog SET lock_timeout = '3s' AS $$
DECLARE
  op webcam_replacement.operations;
  inst webcam_replacement.test_instances;
  attempt webcam_replacement.cutovers;
BEGIN
  IF NOT webcam_replacement.owns_cutover(p_id,p_token) OR nullif(btrim(p_actor),'') IS NULL
  THEN RAISE EXCEPTION 'Missing lease or operator'; END IF;
  SELECT * INTO STRICT op FROM webcam_replacement.operations WHERE id=p_id FOR UPDATE;
  PERFORM pg_advisory_xact_lock(hashtextextended(op.webcam_id::text,174931));
  PERFORM pg_advisory_xact_lock(174931,1);
  SELECT * INTO attempt FROM webcam_replacement.cutovers WHERE operation_id=p_id FOR UPDATE;
  SELECT * INTO inst FROM webcam_replacement.test_instances WHERE id=p_id FOR UPDATE;
  IF op.state <> 'rolled_back' OR op.completed_at IS NOT NULL OR op.previous_access_id IS NOT NULL
    OR inst.id IS NULL OR inst.revision IS DISTINCT FROM p_revision
    OR attempt.operation_id IS NULL OR attempt.started_at IS DISTINCT FROM p_started
    OR attempt.restored_at IS NULL OR NOT (attempt.phase='restored' OR
      (attempt.phase='restore_blocked' AND attempt.detail IS NOT DISTINCT FROM 'reconnect_previous_device'))
    OR EXISTS (SELECT 1 FROM webcam_replacement.operations WHERE webcam_id=op.webcam_id AND id<>p_id
               AND (created_at>=op.created_at OR state IN ('preparing','awaiting_live_checks')))
    OR EXISTS (SELECT 1 FROM public.webcams2 WHERE slug=inst.slug OR id=p_id)
  THEN RAISE EXCEPTION 'Attempt cannot be reopened'; END IF;
  PERFORM 1 FROM public.webcams2 WHERE id=op.webcam_id FOR SHARE;
  PERFORM 1 FROM public.webcam_details WHERE id=(op.original->>'details')::uuid FOR SHARE;
  PERFORM 1 FROM public.webcam_access WHERE id IN (p_id,(op.original->>'access_id')::uuid) ORDER BY id FOR SHARE;
  IF sha256(convert_to(webcam_replacement.configuration(op.webcam_id)::text,'UTF8')) IS DISTINCT FROM op.original_revision
    OR NOT EXISTS (SELECT 1 FROM webcam_replacement.staged_access(p_id) a WHERE nullif(a.password,'') IS NOT NULL
      AND (NOT (inst.target->>'vpn')::boolean OR nullif(a.router_password,'') IS NOT NULL
        OR ((inst.target->>'mikrotik_vpn_cert') = (op.original#>>'{access,mikrotik_vpn_cert}')
          AND (inst.target->>'mikrotik_vpn_ip') = (op.original#>>'{access,mikrotik_vpn_ip}')
          AND (inst.target->>'mikrotik_user') = (op.original#>>'{access,mikrotik_user}'))))
    OR EXISTS (SELECT 1 FROM webcam_replacement.vpn_reservations
      WHERE instance_id=p_id AND certificate IS DISTINCT FROM inst.target->>'mikrotik_vpn_cert')
  THEN RAISE EXCEPTION 'Configuration or credentials changed'; END IF;
  PERFORM webcam_replacement.assert_exclusive(op.original);
  PERFORM webcam_replacement.check_assignments(p_id,inst.hardware,inst.lab,inst.target,op.original);
  INSERT INTO webcam_replacement.attempt_history
    (operation_id,started_at,restored_at,phase,failure,detail,revision,reopened_by)
  VALUES (p_id,attempt.started_at,attempt.restored_at,attempt.phase,attempt.failure,attempt.detail,p_revision,p_actor);
  DELETE FROM webcam_replacement.cutovers WHERE operation_id=p_id;
  -- Keep the lab proof and private monitoring history. Site checks, mask review
  -- and explicit activation must be repeated after an operator reopens a test.
  DELETE FROM webcam_replacement.probes WHERE instance_id=p_id AND phase IN ('site','live');
  UPDATE webcam_replacement.operations SET state='preparing',activated_by=NULL,
    rolled_back_by=NULL,applied_revision=NULL WHERE id=p_id;
END;
$$;
REVOKE ALL ON FUNCTION webcam_replacement.reopen_test(uuid,uuid,integer,timestamptz,text) FROM PUBLIC;
COMMIT;
