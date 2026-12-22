BEGIN;

CREATE TABLE webcam_replacement.cutovers (
  operation_id uuid PRIMARY KEY REFERENCES webcam_replacement.operations,
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  phase text NOT NULL CHECK (phase IN (
    'encoder', 'media', 'completed', 'restore_encoder', 'restore_media',
    'restored', 'restore_blocked'
  )),
  started_at timestamptz NOT NULL,
  deadline timestamptz NOT NULL,
  restored_at timestamptz,
  wanted_source text NOT NULL CHECK (wanted_source ~ '^[0-9a-f]{64}$'),
  previous_source text NOT NULL CHECK (previous_source ~ '^[0-9a-f]{64}$'),
  encoder_hosts text[] NOT NULL CHECK (cardinality(encoder_hosts) > 0),
  stream_cursor jsonb,
  snapshot_mode text CHECK (snapshot_mode IN ('public', 'private_disabled')),
  detail text,
  failure text,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX cutovers_to_process
  ON webcam_replacement.cutovers (updated_at)
  WHERE phase IN ('encoder', 'media', 'restore_encoder', 'restore_media');

REVOKE ALL ON webcam_replacement.cutovers FROM PUBLIC;

CREATE FUNCTION webcam_replacement.begin_or_resume(p_webcam uuid, p_candidate uuid, p_actor text)
RETURNS uuid LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  original_slug text;
  test_slug text;
  existing uuid;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(p_webcam::text, 174931));
  SELECT slug INTO original_slug FROM public.webcams2 WHERE id = p_webcam FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Unknown webcam'; END IF;
  SELECT o.id INTO existing FROM webcam_replacement.operations o
  LEFT JOIN webcam_replacement.cutovers c ON c.operation_id = o.id
  WHERE o.webcam_id = p_webcam AND (o.state IN ('preparing', 'awaiting_live_checks')
    OR c.phase IN ('restore_encoder', 'restore_media', 'restore_blocked'))
  ORDER BY (o.state IN ('preparing', 'awaiting_live_checks')) DESC, o.created_at DESC LIMIT 1;
  IF FOUND THEN RETURN existing; END IF;
  test_slug := coalesce(nullif(btrim(regexp_replace(lower(original_slug), '[^a-z0-9]+', '-', 'g'), '-'), ''), 'webcam')
    || '-test';
  IF EXISTS (SELECT 1 FROM public.webcams2 WHERE slug = test_slug)
    OR EXISTS (SELECT 1 FROM webcam_replacement.test_instances WHERE slug = test_slug) THEN
    test_slug := test_slug || '-' || left(p_candidate::text, 8);
  END IF;
  RETURN webcam_replacement.begin_test(p_candidate, p_webcam, test_slug, p_actor);
END;
$$;

CREATE FUNCTION webcam_replacement.reserve_vpn(p_id uuid, p_device text, p_certificate text)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  PERFORM 1 FROM webcam_replacement.operations WHERE id = p_id AND state = 'preparing' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Replacement is no longer editable'; END IF;
  PERFORM pg_advisory_xact_lock(174931, 1);
  IF EXISTS (SELECT 1 FROM public.webcam_access WHERE lower(btrim(mikrotik_vpn_cert)) = p_certificate)
    OR EXISTS (SELECT 1 FROM webcam_replacement.test_instances WHERE id <> p_id
      AND p_certificate IN (lower(btrim(lab->>'mikrotik_vpn_cert')), lower(btrim(target->>'mikrotik_vpn_cert')))) THEN
    RAISE EXCEPTION 'VPN profile already assigned';
  END IF;
  INSERT INTO webcam_replacement.vpn_reservations AS r (instance_id, device_name, certificate)
  VALUES (p_id, p_device, p_certificate)
  ON CONFLICT (instance_id) DO UPDATE SET device_name = excluded.device_name
  WHERE r.device_name = excluded.device_name AND r.certificate = excluded.certificate;
  IF NOT FOUND THEN RAISE EXCEPTION 'Replacement already has a VPN reservation'; END IF;
END;
$$;

CREATE TABLE webcam_replacement.cutover_leases (
  webcam_id uuid PRIMARY KEY,
  token uuid NOT NULL,
  expires_at timestamptz NOT NULL
);
REVOKE ALL ON webcam_replacement.cutover_leases FROM PUBLIC;

CREATE FUNCTION webcam_replacement.claim_cutover(p_id uuid, p_token uuid)
RETURNS TABLE (webcam_id uuid, locked boolean) LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  original uuid;
BEGIN
  SELECT o.webcam_id INTO original FROM webcam_replacement.operations o WHERE o.id = p_id;
  IF NOT FOUND THEN RETURN; END IF;
  INSERT INTO webcam_replacement.cutover_leases AS lease VALUES (original, p_token, clock_timestamp() + interval '5 minutes')
  ON CONFLICT ON CONSTRAINT cutover_leases_pkey DO UPDATE SET token = excluded.token, expires_at = excluded.expires_at
  WHERE lease.expires_at < clock_timestamp();
  RETURN QUERY SELECT original, FOUND;
END;
$$;

CREATE FUNCTION webcam_replacement.owns_cutover(p_id uuid, p_token uuid)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT EXISTS (SELECT 1 FROM webcam_replacement.cutover_leases l
    JOIN webcam_replacement.operations o ON o.webcam_id = l.webcam_id
    WHERE o.id = p_id AND l.token = p_token AND l.expires_at > statement_timestamp())
$$;

CREATE FUNCTION webcam_replacement.encoder_hosts(p_id uuid)
RETURNS text[] LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT ARRAY(SELECT DISTINCT coalesce(e.hostname, '') FROM public.encoders_webcams link
    LEFT JOIN public.encoders e ON e.id = link.encoders_id WHERE link.webcams_id = p_id ORDER BY 1)
$$;

CREATE FUNCTION webcam_replacement.source_revision(p_access jsonb)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
  SELECT encode(sha256(convert_to(array_to_json(ARRAY[
    coalesce(p_access->>'host', ''), coalesce(p_access->>'rtsp_port', ''), coalesce(p_access->>'user', ''),
    coalesce(p_access->>'password', ''), coalesce(p_access->>'url_rtsp', '')
  ])::text, 'UTF8')), 'hex')
$$;

CREATE FUNCTION webcam_replacement.start_cutover(
  p_id uuid, p_token uuid, p_revision integer, p_actor text, p_access_id uuid, p_version text,
  p_hosts text[], p_started timestamptz, p_deadline timestamptz
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  original uuid;
  previous_source text;
BEGIN
  IF NOT webcam_replacement.owns_cutover(p_id, p_token) THEN RAISE EXCEPTION 'Cutover lease expired'; END IF;
  SELECT webcam_id INTO STRICT original FROM webcam_replacement.operations WHERE id = p_id;
  LOCK TABLE public.encoders_webcams, public.encoders IN SHARE MODE;
  IF webcam_replacement.encoder_hosts(original) IS DISTINCT FROM p_hosts THEN
    RAISE EXCEPTION 'Westlake assignments changed';
  END IF;
  previous_source := webcam_replacement.source_revision(webcam_replacement.configuration(original)->'access');
  PERFORM webcam_replacement.activate(p_id, p_revision, p_actor, p_access_id, p_version);
  INSERT INTO webcam_replacement.cutovers
    (operation_id, actor, phase, started_at, deadline, wanted_source, previous_source, encoder_hosts)
  VALUES (p_id, p_actor, 'encoder', p_started, p_deadline,
    webcam_replacement.source_revision(webcam_replacement.configuration(original)->'access'), previous_source, p_hosts);
END;
$$;

CREATE FUNCTION webcam_replacement.restore_cutover(
  p_id uuid, p_token uuid, p_actor text, p_reason text, p_restored timestamptz, p_deadline timestamptz
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  original_id uuid;
BEGIN
  IF NOT webcam_replacement.owns_cutover(p_id, p_token) THEN RAISE EXCEPTION 'Cutover lease expired'; END IF;
  SELECT webcam_id INTO STRICT original_id FROM webcam_replacement.operations WHERE id = p_id;
  PERFORM pg_advisory_xact_lock(hashtextextended(original_id::text, 174931));
  IF EXISTS (SELECT 1 FROM webcam_replacement.operations o WHERE o.webcam_id = original_id
    AND o.id <> p_id AND o.state IN ('preparing', 'awaiting_live_checks')) THEN
    RAISE EXCEPTION 'Another replacement is active';
  END IF;
  PERFORM webcam_replacement.rollback(p_id, p_actor);
  UPDATE webcam_replacement.cutovers SET phase = 'restore_encoder', failure = coalesce(failure, p_reason),
    detail = NULL, stream_cursor = NULL, snapshot_mode = NULL, restored_at = p_restored, deadline = p_deadline,
    updated_at = clock_timestamp() WHERE operation_id = p_id;
END;
$$;

CREATE FUNCTION webcam_replacement.finish_cutover(
  p_id uuid, p_token uuid, p_actor text, p_restoring boolean, p_snapshot text, p_cursor jsonb
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NOT webcam_replacement.owns_cutover(p_id, p_token) THEN RAISE EXCEPTION 'Cutover lease expired'; END IF;
  IF p_restoring THEN
    LOCK TABLE public.webcams2, public.webcam_details, public.webcam_access IN SHARE MODE;
    IF NOT EXISTS (SELECT 1 FROM webcam_replacement.operations WHERE id = p_id AND state = 'rolled_back'
      AND original_revision = sha256(convert_to(webcam_replacement.configuration(webcam_id)::text, 'UTF8'))) THEN
      UPDATE webcam_replacement.cutovers SET phase = 'restore_blocked', detail = 'configuration_conflict',
        updated_at = clock_timestamp() WHERE operation_id = p_id;
      RETURN;
    END IF;
  ELSE
    PERFORM webcam_replacement.record_probe(t.id, t.revision, 'live', t.hardware->>'serial_number',
      '{"stream":true,"snapshot":true}'::jsonb) FROM webcam_replacement.test_instances t WHERE t.id = p_id;
    PERFORM webcam_replacement.complete(p_id, p_actor);
  END IF;
  UPDATE webcam_replacement.cutovers SET phase = CASE WHEN p_restoring THEN 'restored' ELSE 'completed' END,
    detail = NULL, snapshot_mode = p_snapshot, stream_cursor = p_cursor, updated_at = clock_timestamp()
    WHERE operation_id = p_id;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webcam_replacement FROM PUBLIC;

COMMIT;
