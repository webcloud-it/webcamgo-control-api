BEGIN;

CREATE SCHEMA webcam_replacement;
REVOKE ALL ON SCHEMA webcam_replacement FROM PUBLIC;

CREATE TABLE webcam_replacement.operations (
  id uuid PRIMARY KEY,
  webcam_id uuid NOT NULL,
  state text NOT NULL DEFAULT 'preparing'
    CHECK (state IN ('preparing', 'awaiting_live_checks', 'completed', 'rolled_back', 'cancelled')),
  original jsonb NOT NULL,
  original_revision bytea NOT NULL,
  previous_access_id uuid,
  applied_revision bytea,
  created_by text NOT NULL CHECK (btrim(created_by) <> ''),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  activated_by text,
  completed_by text,
  completed_at timestamptz,
  live_checks jsonb,
  rolled_back_by text
);

CREATE UNIQUE INDEX one_open_replacement_per_webcam
  ON webcam_replacement.operations (webcam_id)
  WHERE state IN ('preparing', 'awaiting_live_checks');

CREATE TABLE webcam_replacement.test_instances (
  id uuid PRIMARY KEY REFERENCES webcam_replacement.operations,
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  revision integer NOT NULL DEFAULT 0,
  lab jsonb,
  target jsonb,
  hardware jsonb,
  camera_credential_ref text,
  router_credential_ref text,
  profiles jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE webcam_replacement.probes (
  instance_id uuid NOT NULL REFERENCES webcam_replacement.test_instances ON DELETE CASCADE,
  phase text NOT NULL CHECK (phase IN ('lab', 'site', 'live')),
  revision integer NOT NULL,
  serial text NOT NULL,
  checks jsonb NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (instance_id, phase)
);

CREATE VIEW webcam_replacement.status AS
SELECT o.id, o.webcam_id, o.state, o.created_at, o.completed_at,
  t.slug AS test_slug, t.revision, t.lab, t.target, t.hardware, t.profiles, o.live_checks,
  o.original #- '{access,password}' #- '{access,mikrotik_password}' AS original,
  coalesce((
    SELECT jsonb_object_agg(p.phase, jsonb_build_object(
      'checks', p.checks, 'serial', p.serial, 'checked_at', p.checked_at
    ))
    FROM webcam_replacement.probes p WHERE p.instance_id = t.id
  ), '{}') AS probes
FROM webcam_replacement.operations o
LEFT JOIN webcam_replacement.test_instances t ON t.id = o.id;

-- This is the complete allowlist of connection fields writable on the original.
CREATE FUNCTION webcam_replacement.connection(p_access public.webcam_access)
RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT jsonb_build_object(
    'host', p_access.host, 'http_port', p_access.http_port, 'rtsp_port', p_access.rtsp_port,
    'url_rtsp', p_access.url_rtsp, 'user', p_access."user", 'password', p_access.password,
    'private_ip', p_access.private_ip, 'gateway_ip', p_access.gateway_ip,
    'public_static_ip', p_access.public_static_ip, 'vpn', p_access.vpn,
    'mikrotik_vpn_ip', p_access.mikrotik_vpn_ip, 'mikrotik_winbox_port', p_access.mikrotik_winbox_port,
    'mikrotik_user', p_access.mikrotik_user, 'mikrotik_password', p_access.mikrotik_password,
    'mikrotik_vpn_cert', p_access.mikrotik_vpn_cert
  );
$$;

CREATE FUNCTION webcam_replacement.configuration(p_webcam uuid)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'details', d.id, 'access_id', a.id,
    'hardware_id', d.webcam_hardware_id, 'software_id', d.webcam_software_id,
    'encoding_params_id', d.encoding_params_id, 'streaming_params_id', d.streaming_params_id,
    'webcam_params_snapshot_id', d.webcam_params_snapshot_id,
    'access', webcam_replacement.connection(a)
  )
  FROM public.webcams2 w
  JOIN public.webcam_details d ON d.id = w.webcam_details_id
  JOIN public.webcam_access a ON a.id = d.webcam_access_id
  WHERE w.id = p_webcam;
$$;

CREATE FUNCTION webcam_replacement.begin_test(p_id uuid, p_webcam uuid, p_slug text, p_actor text)
RETURNS uuid LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  baseline jsonb;
BEGIN
  IF p_id = p_webcam OR EXISTS (SELECT 1 FROM public.webcams2 WHERE id = p_id OR slug = p_slug) THEN
    RAISE EXCEPTION 'Test identity already belongs to the operational catalog';
  END IF;
  baseline := webcam_replacement.configuration(p_webcam);
  IF baseline IS NULL THEN
    RAISE EXCEPTION 'Original webcam has no linked details or access';
  END IF;
  INSERT INTO webcam_replacement.operations (id, webcam_id, original, original_revision, created_by)
  VALUES (p_id, p_webcam, baseline #- '{access,password}' #- '{access,mikrotik_password}',
    sha256(convert_to(baseline::text, 'UTF8')), p_actor)
  ON CONFLICT (id) DO NOTHING;
  IF NOT FOUND THEN
    IF NOT EXISTS (
      SELECT 1 FROM webcam_replacement.operations o
      JOIN webcam_replacement.test_instances t ON t.id = o.id
      WHERE o.id = p_id AND o.webcam_id = p_webcam AND t.slug = p_slug
    ) THEN
      RAISE EXCEPTION 'Test identity already used';
    END IF;
    RETURN p_id;
  END IF;
  INSERT INTO webcam_replacement.test_instances (id, slug) VALUES (p_id, p_slug);
  RETURN p_id;
END;
$$;

CREATE FUNCTION webcam_replacement.normalized_host(p_host text)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $$
DECLARE
  candidate text := lower(rtrim(btrim(p_host), '.'));
BEGIN
  IF candidate ~ '^[0-9a-f:.]+$' THEN
    BEGIN
      RETURN host(candidate::inet);
    EXCEPTION WHEN invalid_text_representation THEN
      RETURN candidate;
    END;
  END IF;
  RETURN candidate;
END;
$$;

CREATE FUNCTION webcam_replacement.assert_endpoint(
  p_connection jsonb, p_allowed_access uuid
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  proposed public.webcam_access := jsonb_populate_record(NULL::public.webcam_access, p_connection);
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.webcam_access a
    WHERE a.id IS DISTINCT FROM p_allowed_access
      AND webcam_replacement.normalized_host(a.host) = webcam_replacement.normalized_host(proposed.host)
      AND ARRAY[a.http_port, a.rtsp_port] && ARRAY[proposed.http_port, proposed.rtsp_port]
  ) THEN
    RAISE EXCEPTION 'Camera endpoint already assigned';
  END IF;
END;
$$;

CREATE FUNCTION webcam_replacement.check_connection(p_connection jsonb, p_allowed_access uuid)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  proposed public.webcam_access;
BEGIN
  IF jsonb_typeof(p_connection) IS DISTINCT FROM 'object'
    OR p_connection ?| ARRAY['password', 'mikrotik_password']
  THEN
    RAISE EXCEPTION 'Use credential references for the test connection';
  END IF;
  proposed := jsonb_populate_record(NULL::public.webcam_access, p_connection);
  IF EXISTS (
    SELECT 1 FROM jsonb_object_keys(p_connection) AS field(name)
    WHERE NOT webcam_replacement.connection(proposed) ? field.name
  )
    OR nullif(btrim(proposed.host), '') IS NULL
    OR nullif(btrim(proposed."user"), '') IS NULL
    OR proposed.http_port IS NULL OR proposed.http_port NOT BETWEEN 1 AND 65535
    OR proposed.rtsp_port IS NULL OR proposed.rtsp_port NOT BETWEEN 1 AND 65535
    OR p_connection->>'url_rtsp' IS NULL OR p_connection->>'url_rtsp' !~ '^(|/[^[:space:]]*)$'
    OR jsonb_typeof(p_connection->'vpn') IS DISTINCT FROM 'boolean'
    OR (proposed.vpn AND (
      nullif(btrim(proposed.mikrotik_vpn_ip::text), '') IS NULL
      OR nullif(btrim(proposed.mikrotik_vpn_cert), '') IS NULL
      OR nullif(btrim(proposed.mikrotik_user), '') IS NULL
    ))
    OR (NOT proposed.vpn AND (
      proposed.mikrotik_vpn_ip IS NOT NULL OR proposed.mikrotik_vpn_cert IS NOT NULL
      OR proposed.mikrotik_user IS NOT NULL OR proposed.mikrotik_winbox_port IS NOT NULL
    ))
  THEN
    RAISE EXCEPTION 'Incomplete or invalid test connection';
  END IF;
  PERFORM webcam_replacement.assert_endpoint(p_connection, p_allowed_access);
END;
$$;

CREATE FUNCTION webcam_replacement.check_assignments(
  p_id uuid, p_hardware jsonb, p_lab jsonb, p_target jsonb, p_original jsonb
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  link jsonb;
  is_target boolean;
  same_router boolean;
  access_id uuid := (p_original->>'access_id')::uuid;
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.webcam_hardware h
    WHERE (h.id = (p_original->>'hardware_id')::uuid
      AND upper(btrim(h.serial_number)) = p_hardware->>'serial_number')
      OR (h.wgo_id = (p_hardware->>'wgo_id')::integer
        AND upper(btrim(h.serial_number)) IS DISTINCT FROM p_hardware->>'serial_number')
  ) OR EXISTS (
    SELECT 1 FROM public.webcam_hardware h
    JOIN public.webcam_details d ON d.webcam_hardware_id = h.id
    WHERE upper(btrim(h.serial_number)) = p_hardware->>'serial_number' AND d.in_use IS TRUE
  ) THEN
    RAISE EXCEPTION 'Camera serial or WGO ID already assigned';
  END IF;

  PERFORM webcam_replacement.check_connection(p_lab, NULL);
  PERFORM webcam_replacement.check_connection(p_target, access_id);
  FOR link, is_target IN SELECT p_lab, false UNION ALL SELECT p_target, true LOOP
    CONTINUE WHEN NOT (link->>'vpn')::boolean;
    same_router := is_target AND
      link->>'mikrotik_vpn_cert' IS NOT DISTINCT FROM p_original->'access'->>'mikrotik_vpn_cert' AND
      link->>'mikrotik_vpn_ip' IS NOT DISTINCT FROM p_original->'access'->>'mikrotik_vpn_ip' AND
      link->>'mikrotik_user' IS NOT DISTINCT FROM p_original->'access'->>'mikrotik_user' AND
      link->>'mikrotik_winbox_port' IS NOT DISTINCT FROM p_original->'access'->>'mikrotik_winbox_port';
    IF NOT same_router AND EXISTS (
      SELECT 1 FROM public.webcam_access a
      WHERE lower(btrim(a.mikrotik_vpn_cert)) = lower(btrim(link->>'mikrotik_vpn_cert'))
        OR webcam_replacement.normalized_host(a.mikrotik_vpn_ip::text)
          = webcam_replacement.normalized_host(link->>'mikrotik_vpn_ip')
    ) THEN
      RAISE EXCEPTION 'VPN address or certificate already assigned';
    END IF;
  END LOOP;

  IF EXISTS (
    SELECT 1 FROM webcam_replacement.test_instances t
    WHERE t.id <> p_id AND (t.hardware->>'serial_number' = p_hardware->>'serial_number'
      OR t.hardware->>'wgo_id' = p_hardware->>'wgo_id')
  ) OR EXISTS (
    SELECT 1 FROM webcam_replacement.test_instances t
    CROSS JOIN LATERAL (VALUES (t.lab), (t.target)) other(connection)
    CROSS JOIN (VALUES (p_lab), (p_target)) candidate(connection)
    WHERE t.id <> p_id AND (
      (
        webcam_replacement.normalized_host(other.connection->>'host')
          = webcam_replacement.normalized_host(candidate.connection->>'host')
        AND ARRAY[(other.connection->>'http_port')::integer, (other.connection->>'rtsp_port')::integer]
          && ARRAY[(candidate.connection->>'http_port')::integer, (candidate.connection->>'rtsp_port')::integer]
      )
      OR lower(btrim(other.connection->>'mikrotik_vpn_cert'))
        = lower(btrim(candidate.connection->>'mikrotik_vpn_cert'))
      OR webcam_replacement.normalized_host(other.connection->>'mikrotik_vpn_ip')
        = webcam_replacement.normalized_host(candidate.connection->>'mikrotik_vpn_ip')
    )
  ) THEN
    RAISE EXCEPTION 'Serial, WGO ID, endpoint or VPN reserved by another test';
  END IF;
END;
$$;

CREATE FUNCTION webcam_replacement.configure_test(
  p_id uuid, p_revision integer, p_lab jsonb, p_target jsonb, p_hardware jsonb,
  p_camera_credential_ref text, p_router_credential_ref text DEFAULT NULL, p_profiles jsonb DEFAULT '{}'
)
RETURNS integer LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  operation webcam_replacement.operations;
  instance webcam_replacement.test_instances;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  IF operation.state <> 'preparing' THEN
    RAISE EXCEPTION 'Replacement is no longer editable';
  END IF;
  -- Serialize reservations across different tests, including their first configuration.
  PERFORM pg_advisory_xact_lock(174931, 1);
  SELECT * INTO STRICT instance FROM webcam_replacement.test_instances WHERE id = p_id FOR UPDATE;
  IF instance.revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'Test revision changed';
  END IF;
  IF jsonb_typeof(p_hardware) IS DISTINCT FROM 'object'
    OR p_hardware - ARRAY['serial_number','wgo_id','webcam_models_id','firmware_version','onvif_version'] <> '{}'
    OR nullif(btrim(p_hardware->>'serial_number'), '') IS NULL
    OR nullif(btrim(p_hardware->>'firmware_version'), '') IS NULL
    OR p_hardware->>'webcam_models_id' IS NULL
    OR coalesce((p_hardware->>'wgo_id')::integer, 1) < 1
    OR nullif(btrim(p_camera_credential_ref), '') IS NULL
    OR jsonb_typeof(p_profiles) IS DISTINCT FROM 'object'
    OR p_profiles - ARRAY['encoding_params_id','streaming_params_id','webcam_params_snapshot_id'] <> '{}'
    OR EXISTS (SELECT 1 FROM jsonb_each(p_profiles) WHERE jsonb_typeof(value) <> 'string')
  THEN
    RAISE EXCEPTION 'Incomplete or unsupported technical configuration';
  END IF;
  p_hardware := p_hardware || jsonb_build_object(
    'serial_number', upper(btrim(p_hardware->>'serial_number')),
    'wgo_id', (p_hardware->>'wgo_id')::integer,
    'firmware_version', btrim(p_hardware->>'firmware_version'),
    'onvif_version', nullif(btrim(p_hardware->>'onvif_version'), '')
  );
  IF NOT EXISTS (
    SELECT 1 FROM public.webcam_models WHERE id = (p_hardware->>'webcam_models_id')::uuid
  ) THEN
    RAISE EXCEPTION 'Camera model is missing from the catalog';
  END IF;
  PERFORM webcam_replacement.check_assignments(p_id, p_hardware, p_lab, p_target, operation.original);
  UPDATE webcam_replacement.test_instances
  SET lab = p_lab, target = p_target, hardware = p_hardware, profiles = p_profiles,
      camera_credential_ref = p_camera_credential_ref, router_credential_ref = p_router_credential_ref,
      revision = revision + 1
  WHERE id = p_id RETURNING revision INTO p_revision;
  DELETE FROM webcam_replacement.probes WHERE instance_id = p_id;
  RETURN p_revision;
END;
$$;

CREATE FUNCTION webcam_replacement.record_probe(
  p_id uuid, p_revision integer, p_phase text, p_serial text, p_checks jsonb
)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  operation webcam_replacement.operations;
  instance webcam_replacement.test_instances;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  SELECT * INTO STRICT instance FROM webcam_replacement.test_instances WHERE id = p_id;
  IF instance.revision IS DISTINCT FROM p_revision OR instance.revision = 0
    OR (p_phase IN ('lab', 'site') AND operation.state <> 'preparing')
    OR (p_phase = 'live' AND operation.state <> 'awaiting_live_checks')
  THEN
    RAISE EXCEPTION 'Probe no longer matches the replacement';
  END IF;
  IF jsonb_typeof(p_checks) IS DISTINCT FROM 'object'
    OR p_checks - ARRAY['connectivity','onvif','rtsp','snapshot','vpn','mikrotik','stream'] <> '{}'
    OR EXISTS (SELECT 1 FROM jsonb_each(p_checks) WHERE jsonb_typeof(value) <> 'boolean')
  THEN
    RAISE EXCEPTION 'Invalid probe results';
  END IF;
  INSERT INTO webcam_replacement.probes (instance_id, phase, revision, serial, checks)
  VALUES (p_id, p_phase, p_revision, upper(btrim(p_serial)), p_checks)
  ON CONFLICT (instance_id, phase) DO UPDATE
  SET revision = excluded.revision, serial = excluded.serial, checks = excluded.checks,
      checked_at = clock_timestamp();
END;
$$;

CREATE FUNCTION webcam_replacement.probe_passed(
  p_instance webcam_replacement.test_instances, p_phase text, p_vpn boolean
)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM webcam_replacement.probes p
    WHERE p.instance_id = p_instance.id AND p.phase = p_phase
      AND p.revision = p_instance.revision AND p.serial = p_instance.hardware->>'serial_number'
      AND (p_phase = 'lab' OR p.checked_at >= statement_timestamp() - interval '15 minutes')
      AND p.checks @> CASE WHEN p_phase = 'live'
        THEN '{"stream":true,"snapshot":true}'::jsonb
        ELSE '{"connectivity":true,"onvif":true,"rtsp":true,"snapshot":true}'::jsonb END
      AND (NOT p_vpn OR p_phase = 'live' OR p.checks @> '{"vpn":true,"mikrotik":true}'::jsonb)
  );
$$;

CREATE FUNCTION webcam_replacement.write_configuration(p_config jsonb)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  next_access public.webcam_access :=
    jsonb_populate_record(NULL::public.webcam_access, p_config->'access');
BEGIN
  UPDATE public.webcam_access
  SET host = next_access.host, http_port = next_access.http_port, rtsp_port = next_access.rtsp_port,
      url_rtsp = next_access.url_rtsp, "user" = next_access."user", password = next_access.password,
      private_ip = next_access.private_ip, gateway_ip = next_access.gateway_ip,
      public_static_ip = next_access.public_static_ip, vpn = next_access.vpn,
      mikrotik_vpn_ip = next_access.mikrotik_vpn_ip, mikrotik_winbox_port = next_access.mikrotik_winbox_port,
      mikrotik_user = next_access.mikrotik_user, mikrotik_password = next_access.mikrotik_password,
      mikrotik_vpn_cert = next_access.mikrotik_vpn_cert
  WHERE id = (p_config->>'access_id')::uuid
    AND webcam_replacement.connection(webcam_access) IS DISTINCT FROM p_config->'access';
  UPDATE public.webcam_details
  SET webcam_hardware_id = (p_config->>'hardware_id')::uuid,
      webcam_software_id = (p_config->>'software_id')::uuid,
      encoding_params_id = (p_config->>'encoding_params_id')::uuid,
      streaming_params_id = (p_config->>'streaming_params_id')::uuid,
      webcam_params_snapshot_id = (p_config->>'webcam_params_snapshot_id')::uuid
  WHERE id = (p_config->>'details')::uuid;
END;
$$;

CREATE FUNCTION webcam_replacement.assert_exclusive(p_config jsonb)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.webcams2 WHERE webcam_details_id = (p_config->>'details')::uuid
    GROUP BY webcam_details_id HAVING count(*) > 1
  ) OR EXISTS (
    SELECT 1 FROM public.webcam_details
    WHERE webcam_access_id = (p_config->>'access_id')::uuid AND id <> (p_config->>'details')::uuid
  ) THEN
    RAISE EXCEPTION 'Original details or access are shared';
  END IF;
END;
$$;

CREATE FUNCTION webcam_replacement.staged_access(p_id uuid)
RETURNS TABLE (password text, router_password text, version text)
LANGUAGE sql STABLE SET search_path = pg_catalog AS $$
  SELECT a.password, a.mikrotik_password, a.xmin::text
  FROM public.webcam_access a
  JOIN webcam_replacement.test_instances t ON t.id = a.id
  WHERE a.id = p_id AND a.host = 'replacement-' || p_id::text || '.invalid'
    AND NOT EXISTS (SELECT 1 FROM public.webcam_details d WHERE d.webcam_access_id = a.id)
$$;

CREATE FUNCTION webcam_replacement.activate(
  p_id uuid, p_revision integer, p_actor text, p_access_id uuid, p_access_version text
)
RETURNS text LANGUAGE plpgsql SET search_path = pg_catalog SET lock_timeout = '3s' AS $$
DECLARE
  operation webcam_replacement.operations;
  instance webcam_replacement.test_instances;
  hardware public.webcam_hardware;
  software public.webcam_software;
  model_id uuid;
  original_config jsonb;
  proposed_access jsonb;
  next_config jsonb;
  staged record;
  backup_id uuid;
  router_password text;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  IF operation.state IN ('awaiting_live_checks', 'completed') THEN RETURN operation.state; END IF;
  IF operation.state <> 'preparing' OR nullif(btrim(p_actor), '') IS NULL OR p_access_id IS DISTINCT FROM p_id THEN
    RAISE EXCEPTION 'Invalid activation';
  END IF;
  PERFORM pg_advisory_xact_lock(174931, 1);
  SELECT * INTO STRICT instance FROM webcam_replacement.test_instances WHERE id = p_id;
  IF instance.revision IS DISTINCT FROM p_revision
    OR NOT webcam_replacement.probe_passed(instance, 'lab', (instance.lab->>'vpn')::boolean)
    OR NOT webcam_replacement.probe_passed(instance, 'site', (instance.target->>'vpn')::boolean)
  THEN
    RAISE EXCEPTION 'Current lab and site checks are required';
  END IF;

  -- Serialize the final conflict check with writes from legacy catalog clients.
  LOCK TABLE public.webcams2, public.webcam_details, public.webcam_access,
    public.webcam_hardware, public.webcam_software IN SHARE ROW EXCLUSIVE MODE;
  SELECT * INTO staged FROM webcam_replacement.staged_access(p_access_id);
  IF NOT FOUND OR staged.version IS DISTINCT FROM p_access_version OR nullif(staged.password, '') IS NULL THEN
    RAISE EXCEPTION 'Staged access missing or changed since verification';
  END IF;
  original_config := webcam_replacement.configuration(operation.webcam_id);
  IF sha256(convert_to(original_config::text, 'UTF8')) IS DISTINCT FROM operation.original_revision THEN
    RAISE EXCEPTION 'Original technical configuration changed';
  END IF;
  PERFORM webcam_replacement.assert_exclusive(operation.original);
  PERFORM webcam_replacement.check_assignments(p_id, instance.hardware, instance.lab, instance.target, operation.original);

  model_id := (instance.hardware->>'webcam_models_id')::uuid;
  SELECT * INTO hardware FROM public.webcam_hardware
  WHERE upper(btrim(serial_number)) = instance.hardware->>'serial_number'
  ORDER BY id LIMIT 1;
  IF FOUND THEN
    IF hardware.webcam_models_id IS DISTINCT FROM model_id
      OR hardware.wgo_id IS DISTINCT FROM (instance.hardware->>'wgo_id')::integer
      OR EXISTS (
        SELECT 1 FROM public.webcam_hardware
        WHERE upper(btrim(serial_number)) = instance.hardware->>'serial_number' AND id <> hardware.id
      )
    THEN
      RAISE EXCEPTION 'Conflicting archived hardware identity';
    END IF;
  ELSE
    INSERT INTO public.webcam_hardware (serial_number, webcam_models_id, wgo_id)
    VALUES (instance.hardware->>'serial_number', model_id, (instance.hardware->>'wgo_id')::integer)
    RETURNING * INTO hardware;
  END IF;

  SELECT * INTO software FROM public.webcam_software
  WHERE webcam_models_id = model_id AND firmware_version = instance.hardware->>'firmware_version';
  IF FOUND THEN
    IF instance.hardware->>'onvif_version' IS NOT NULL
      AND software.onvif_version IS DISTINCT FROM instance.hardware->>'onvif_version' THEN
      RAISE EXCEPTION 'ONVIF version conflicts with the existing software catalog';
    END IF;
  ELSE
    INSERT INTO public.webcam_software (webcam_models_id, firmware_version, onvif_version)
    VALUES (model_id, instance.hardware->>'firmware_version', instance.hardware->>'onvif_version')
    RETURNING * INTO software;
  END IF;

  router_password := staged.router_password;
  IF (instance.target->>'vpn')::boolean AND router_password IS NULL THEN
    IF instance.target->>'mikrotik_vpn_cert' IS DISTINCT FROM operation.original->'access'->>'mikrotik_vpn_cert'
      OR instance.target->>'mikrotik_vpn_ip' IS DISTINCT FROM operation.original->'access'->>'mikrotik_vpn_ip'
      OR instance.target->>'mikrotik_user' IS DISTINCT FROM operation.original->'access'->>'mikrotik_user'
    THEN
      RAISE EXCEPTION 'Credentials required for the new MikroTik';
    END IF;
    router_password := original_config->'access'->>'mikrotik_password';
  END IF;
  IF (instance.target->>'vpn')::boolean AND nullif(router_password, '') IS NULL THEN
    RAISE EXCEPTION 'Missing MikroTik credentials';
  END IF;
  proposed_access := webcam_replacement.connection(jsonb_populate_record(
    NULL::public.webcam_access, instance.target || jsonb_build_object(
      'password', staged.password,
      'mikrotik_password', CASE WHEN (instance.target->>'vpn')::boolean THEN router_password END
    )
  ));
  -- Preserve optional network metadata unless the reviewed target explicitly changes it.
  proposed_access := proposed_access || jsonb_build_object(
    'private_ip', coalesce(instance.target->'private_ip', operation.original->'access'->'private_ip'),
    'gateway_ip', coalesce(instance.target->'gateway_ip', operation.original->'access'->'gateway_ip'),
    'public_static_ip', coalesce(instance.target->'public_static_ip', operation.original->'access'->'public_static_ip')
  );
  next_config := operation.original || instance.profiles || jsonb_build_object(
    'hardware_id', hardware.id, 'software_id', software.id, 'access', proposed_access
  );
  BEGIN
    INSERT INTO public.webcam_access (host, http_port, rtsp_port, "user", password, mikrotik_password)
    VALUES ('replacement-backup-' || p_id::text || '.invalid', 80, 554, 'replacement',
      original_config->'access'->>'password', original_config->'access'->>'mikrotik_password')
    RETURNING id INTO backup_id;
    PERFORM webcam_replacement.write_configuration(next_config);
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = SQLSTATE, MESSAGE = 'Could not apply the replacement access';
  END;
  UPDATE webcam_replacement.operations SET state = 'awaiting_live_checks', previous_access_id = backup_id,
    activated_by = p_actor, applied_revision =
      sha256(convert_to(webcam_replacement.configuration(operation.webcam_id)::text, 'UTF8'))
  WHERE id = p_id;
  RETURN 'awaiting_live_checks';
END;
$$;

CREATE FUNCTION webcam_replacement.complete(p_id uuid, p_actor text)
RETURNS text LANGUAGE plpgsql SET search_path = pg_catalog SET lock_timeout = '3s' AS $$
DECLARE
  operation webcam_replacement.operations;
  instance webcam_replacement.test_instances;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  IF operation.state = 'completed' THEN RETURN operation.state; END IF;
  SELECT * INTO STRICT instance FROM webcam_replacement.test_instances WHERE id = p_id;
  LOCK TABLE public.webcams2, public.webcam_details, public.webcam_access IN SHARE MODE;
  IF operation.state <> 'awaiting_live_checks' OR nullif(btrim(p_actor), '') IS NULL
    OR NOT webcam_replacement.probe_passed(instance, 'live', false)
    OR sha256(convert_to(webcam_replacement.configuration(operation.webcam_id)::text, 'UTF8'))
      IS DISTINCT FROM operation.applied_revision
  THEN
    RAISE EXCEPTION 'Successful checks on the active configuration are required before cleanup';
  END IF;
  DELETE FROM public.webcam_access a WHERE a.id = p_id AND a.host = 'replacement-' || p_id::text || '.invalid'
    AND NOT EXISTS (SELECT 1 FROM public.webcam_details d WHERE d.webcam_access_id = a.id);
  UPDATE webcam_replacement.operations
  SET state = 'completed', completed_by = p_actor,
    completed_at = clock_timestamp(), live_checks = (
    SELECT jsonb_build_object('checks', checks, 'serial', serial, 'checked_at', checked_at)
    FROM webcam_replacement.probes WHERE instance_id = p_id AND phase = 'live'
  )
  WHERE id = p_id;
  DELETE FROM webcam_replacement.test_instances WHERE id = p_id;
  RETURN 'completed';
END;
$$;

CREATE FUNCTION webcam_replacement.rollback(p_id uuid, p_actor text)
RETURNS text LANGUAGE plpgsql SET search_path = pg_catalog SET lock_timeout = '3s' AS $$
DECLARE
  operation webcam_replacement.operations;
  active_config jsonb;
  original_config jsonb;
  previous public.webcam_access;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  IF operation.state = 'rolled_back' THEN RETURN operation.state; END IF;
  IF operation.state NOT IN ('awaiting_live_checks', 'completed') OR nullif(btrim(p_actor), '') IS NULL THEN
    RAISE EXCEPTION 'Invalid rollback';
  END IF;
  PERFORM pg_advisory_xact_lock(174931, 1);
  LOCK TABLE public.webcams2, public.webcam_details, public.webcam_access,
    public.webcam_hardware, public.webcam_software IN SHARE ROW EXCLUSIVE MODE;
  active_config := webcam_replacement.configuration(operation.webcam_id);
  IF sha256(convert_to(active_config::text, 'UTF8')) IS DISTINCT FROM operation.applied_revision THEN
    RAISE EXCEPTION 'Active technical configuration changed after activation';
  END IF;
  SELECT * INTO STRICT previous FROM public.webcam_access WHERE id = operation.previous_access_id
    AND host = 'replacement-backup-' || p_id::text || '.invalid'
    AND NOT EXISTS (SELECT 1 FROM public.webcam_details WHERE webcam_access_id = operation.previous_access_id);
  original_config := jsonb_set(operation.original, '{access}', operation.original->'access' ||
    jsonb_build_object('password', previous.password, 'mikrotik_password', previous.mikrotik_password));
  IF sha256(convert_to(original_config::text, 'UTF8')) IS DISTINCT FROM operation.original_revision THEN
    RAISE EXCEPTION 'Previous technical configuration does not match the rollback credentials';
  END IF;
  PERFORM webcam_replacement.assert_exclusive(operation.original);
  PERFORM webcam_replacement.assert_endpoint(
    operation.original->'access',
    (operation.original->>'access_id')::uuid
  );
  IF EXISTS (
    SELECT 1 FROM public.webcam_access a
    WHERE a.id <> (operation.original->>'access_id')::uuid
      AND (
        lower(btrim(a.mikrotik_vpn_cert)) = lower(btrim(operation.original->'access'->>'mikrotik_vpn_cert'))
        OR webcam_replacement.normalized_host(a.mikrotik_vpn_ip::text)
          = webcam_replacement.normalized_host(operation.original->'access'->>'mikrotik_vpn_ip')
      )
      AND (
        operation.original->'access'->>'mikrotik_vpn_cert'
          IS DISTINCT FROM active_config->'access'->>'mikrotik_vpn_cert'
        OR operation.original->'access'->>'mikrotik_vpn_ip'
          IS DISTINCT FROM active_config->'access'->>'mikrotik_vpn_ip'
      )
  ) THEN
    RAISE EXCEPTION 'Previous VPN assignment overlaps another access';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.webcam_details
    WHERE webcam_hardware_id = (operation.original->>'hardware_id')::uuid
      AND id <> (operation.original->>'details')::uuid AND in_use IS TRUE
  ) THEN
    RAISE EXCEPTION 'Previous hardware has been reassigned';
  END IF;
  BEGIN
    PERFORM webcam_replacement.write_configuration(original_config);
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION USING ERRCODE = SQLSTATE, MESSAGE = 'Could not restore the previous access';
  END;
  DELETE FROM public.webcam_access WHERE id = previous.id;
  UPDATE webcam_replacement.operations
  SET state = 'rolled_back', previous_access_id = NULL, rolled_back_by = p_actor WHERE id = p_id;
  RETURN 'rolled_back';
END;
$$;

CREATE FUNCTION webcam_replacement.discard_test(p_id uuid, p_actor text)
RETURNS text LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
  operation webcam_replacement.operations;
BEGIN
  SELECT * INTO STRICT operation FROM webcam_replacement.operations WHERE id = p_id FOR UPDATE;
  IF operation.state NOT IN ('preparing', 'rolled_back', 'cancelled')
    OR nullif(btrim(p_actor), '') IS NULL THEN
    RAISE EXCEPTION 'Cannot discard an active replacement';
  END IF;
  DELETE FROM public.webcam_access a WHERE a.id = p_id AND a.host = 'replacement-' || p_id::text || '.invalid'
    AND NOT EXISTS (SELECT 1 FROM public.webcam_details d WHERE d.webcam_access_id = a.id);
  DELETE FROM webcam_replacement.test_instances WHERE id = p_id;
  IF operation.state = 'preparing' THEN
    UPDATE webcam_replacement.operations SET state = 'cancelled' WHERE id = p_id;
    RETURN 'cancelled';
  END IF;
  RETURN operation.state;
END;
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA webcam_replacement FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webcam_replacement FROM PUBLIC;

COMMIT;
