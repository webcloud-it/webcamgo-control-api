-- Run only against an empty, disposable database.
\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE public.webcam_brands (id uuid PRIMARY KEY, name text);
CREATE TABLE public.webcam_models (
  id uuid PRIMARY KEY, model_number text,
  webcam_brands_id uuid REFERENCES public.webcam_brands
);
CREATE TABLE public.webcam_hardware (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  serial_number text,
  wgo_id integer UNIQUE,
  webcam_models_id uuid REFERENCES public.webcam_models
);
CREATE TABLE public.webcam_software (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  webcam_models_id uuid REFERENCES public.webcam_models,
  firmware_version text,
  onvif_version text,
  UNIQUE (webcam_models_id, firmware_version)
);
CREATE TABLE public.webcam_access (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  host text, http_port integer, rtsp_port integer, url_rtsp text,
  "user" text, password text, private_ip text, gateway_ip text, public_static_ip text,
  vpn boolean, mikrotik_vpn_ip text, mikrotik_winbox_port integer,
  mikrotik_user text, mikrotik_password text, mikrotik_vpn_cert text,
  internet_router_host text
);
CREATE TABLE public.webcam_details (
  id uuid PRIMARY KEY,
  webcam_access_id uuid REFERENCES public.webcam_access,
  webcam_hardware_id uuid REFERENCES public.webcam_hardware,
  webcam_software_id uuid REFERENCES public.webcam_software,
  encoding_params_id uuid, streaming_params_id uuid, webcam_params_snapshot_id uuid,
  in_use boolean, enable_snapshot boolean, notes text,
  locations_id uuid, mask_params_id uuid, status_stream_notification_threshold integer
);
CREATE TABLE public.webcams2 (
  id uuid PRIMARY KEY, slug text NOT NULL UNIQUE, name text,
  webcam_details_id uuid REFERENCES public.webcam_details
);
CREATE TABLE public.webcam_status_logs (webcam_id uuid REFERENCES public.webcams2, status text);
CREATE TABLE public.mikrotik_traffic_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  webcam_access_id uuid NOT NULL REFERENCES public.webcam_access(id) ON DELETE CASCADE,
  interface_name text NOT NULL, rx_bytes bigint NOT NULL, tx_bytes bigint NOT NULL,
  logged_at timestamptz NOT NULL
);
CREATE TABLE public.webcam_downtime_schedules (webcam_id uuid REFERENCES public.webcams2, name text);
CREATE TABLE public.encoders (id uuid PRIMARY KEY, hostname text);
CREATE TABLE public.encoders_webcams (
  webcams_id uuid REFERENCES public.webcams2, encoder text, encoders_id uuid REFERENCES public.encoders
);
CREATE TABLE public.streamers_webcams (webcams_id uuid REFERENCES public.webcams2, streamer text);
CREATE TABLE public.encoding_params (id uuid PRIMARY KEY, height integer, fps integer, bitrate integer);

\ir ../sql/webcam-replacement.sql
\ir ../sql/webcam-replacement-vpn-reservations.sql
\ir ../sql/webcam-replacement-cutover.sql
\ir ../sql/webcam-replacement-monitoring.sql
\ir ../sql/webcam-replacement-inventory.sql
\ir ../sql/webcam-replacement-shared-monitoring.sql
\ir ../sql/webcam-replacement-shared-traffic.sql
\ir ../sql/webcam-replacement-reopen.sql

-- A deliberately restricted role has only the same public catalog read.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'webcam_replacement_catalog_reader') THEN
    CREATE ROLE webcam_replacement_catalog_reader NOLOGIN;
  END IF;
END
$$;
GRANT SELECT ON public.webcams2 TO webcam_replacement_catalog_reader;
SET ROLE webcam_replacement_catalog_reader;
DO $$
BEGIN
  IF has_schema_privilege(current_user, 'webcam_replacement', 'USAGE') THEN
    RAISE EXCEPTION 'Private schema is visible to the public catalog role';
  END IF;
END
$$;
RESET ROLE;

CREATE FUNCTION pg_temp.expect_error(command text, expected text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE command;
  RAISE EXCEPTION 'expected error not raised';
EXCEPTION WHEN OTHERS THEN
  IF position(expected in SQLERRM) = 0 THEN RAISE; END IF;
END;
$$;

DO $$
DECLARE
  model_old uuid := gen_random_uuid();
  model_new uuid := gen_random_uuid();
  hardware_old uuid := gen_random_uuid();
  software_old uuid := gen_random_uuid();
  software_new uuid := gen_random_uuid();
  access_old uuid := gen_random_uuid();
  access_second uuid := gen_random_uuid();
  details_old uuid := gen_random_uuid();
  details_second uuid := gen_random_uuid();
  original_id uuid := gen_random_uuid();
  second_id uuid := gen_random_uuid();
  test_id uuid := gen_random_uuid();
  test_other uuid := gen_random_uuid();
  test_reuse uuid := gen_random_uuid();
  encoder_id uuid := gen_random_uuid();
  original jsonb;
  original_public_details jsonb;
  alternative_profile uuid := gen_random_uuid();
  profile jsonb := jsonb_build_object('webcam_params_snapshot_id', alternative_profile);
  lab jsonb := '{
    "host":"192.0.2.20","http_port":80,"rtsp_port":554,"url_rtsp":"/lab","user":"camera","vpn":false
  }';
  target jsonb := '{
    "host":"198.51.100.40","http_port":8091,"rtsp_port":10555,"url_rtsp":"/resolved","user":"camera",
    "private_ip":"192.0.2.20","gateway_ip":null,"vpn":true,"mikrotik_vpn_ip":"198.51.100.41",
    "mikrotik_winbox_port":8291,"mikrotik_user":"lab-router","mikrotik_vpn_cert":"fixture-new"
  }';
  check_lab jsonb := '{"connectivity":true,"onvif":true,"rtsp":true,"snapshot":true}';
  check_vpn jsonb := '{"vpn":true,"mikrotik":true}';
  hardware jsonb;
  revision integer;
BEGIN
  INSERT INTO public.webcam_models (id, model_number) VALUES (model_old, 'Old model'), (model_new, 'Mockup Model');
  INSERT INTO public.webcam_hardware VALUES (hardware_old, 'PREVIOUS-100', 100, model_old);
  INSERT INTO public.webcam_software VALUES
    (software_old, model_old, 'old firmware', '2.4'), (software_new, model_new, 'new firmware', '2.6');
  INSERT INTO public.webcam_access VALUES
    (access_old, '198.51.100.10', 80, 554, NULL, 'old-user', 'synthetic-old-password',
      '192.0.2.10', '192.0.2.1', '203.0.113.8', true, '198.51.100.11',
      8291, 'old-router', 'synthetic-router-password', 'fixture-old', '192.0.2.1'),
    (access_second, '198.51.100.12', 80, 554, '/second', 'second', 'synthetic',
      NULL, NULL, NULL, false, NULL, NULL, NULL, NULL, NULL, NULL);
  INSERT INTO public.webcam_details VALUES
    (details_old, access_old, hardware_old, software_old, gen_random_uuid(), gen_random_uuid(),
      gen_random_uuid(), true, true, 'notes to keep', gen_random_uuid(), gen_random_uuid(), 300),
    (details_second, access_second, NULL, software_old, NULL, NULL, NULL, true, true, NULL, NULL, NULL, NULL);
  INSERT INTO public.webcams2 VALUES
    (original_id, 'fixture', 'Original name', details_old),
    (second_id, 'second', 'Other webcam with shared software', details_second);
  INSERT INTO public.webcam_status_logs VALUES (original_id, 'up');
  INSERT INTO public.webcam_downtime_schedules VALUES (original_id, 'Night');
  INSERT INTO public.encoders VALUES (encoder_id, 'fixture-encoder');
  INSERT INTO public.encoders_webcams VALUES
    (original_id, 'encoder', encoder_id), (second_id, 'encoder', encoder_id);
  INSERT INTO public.streamers_webcams VALUES (original_id, 'streamer');
  original := webcam_replacement.configuration(original_id);
  SELECT to_jsonb(d) INTO original_public_details FROM public.webcam_details d WHERE id = details_old;
  hardware := jsonb_build_object(
    'serial_number', ' New-200 ', 'wgo_id', 200, 'webcam_models_id', model_new,
    'firmware_version', 'new firmware', 'onvif_version', '2.6'
  );

  PERFORM webcam_replacement.begin_test(test_id, original_id, 'fixture-test', 'technician');
  PERFORM webcam_replacement.begin_test(test_id, original_id, 'fixture-test', 'technician');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.begin_test(%L, %L, %L, %L)', gen_random_uuid(), original_id, 'fixture-test-2', 'technician'
  ), 'one_open_replacement_per_webcam');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.configure_test(%L, 0, %L, %L, %L, %L)',
    test_id, lab || '{"host":"198.51.100.10"}', target, hardware, 'fixture/camera'
  ), 'endpoint already assigned');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.configure_test(%L, 0, %L, %L, %L, %L)',
    test_id, lab, target, hardware || '{"wgo_id":100}', 'fixture/camera'
  ), 'serial or WGO ID already assigned');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.configure_test(%L, 0, %L, %L, %L, %L)',
    test_id, lab, target || '{"mikrotik_vpn_cert":"FIXTURE-OLD"}', hardware, 'fixture/camera'
  ), 'VPN address or certificate already assigned');

  revision := webcam_replacement.configure_test(
    test_id, 0, lab, target, hardware, 'fixture/camera', 'fixture/router', profile
  );
  PERFORM webcam_replacement.begin_test(test_other, second_id, 'second-test', 'technician');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.configure_test(%L, 0, %L, %L, %L, %L)',
    test_other, lab, target, hardware, 'fixture/camera'
  ), 'reserved by another test');
  PERFORM webcam_replacement.discard_test(test_other, 'technician');

  IF webcam_replacement.configuration(original_id) IS DISTINCT FROM original
    OR EXISTS (SELECT 1 FROM public.webcams2 WHERE id = test_id OR slug = 'fixture-test')
    OR EXISTS (SELECT 1 FROM webcam_replacement.operations o WHERE o.id = test_id
      AND o.original->'access' ?| ARRAY['password', 'mikrotik_password'])
    OR (SELECT count(*) FROM public.webcam_access) <> 2
    OR (SELECT count(*) FROM public.webcam_hardware) <> 1
  THEN RAISE EXCEPTION 'Preparation altered the operational catalog'; END IF;

  INSERT INTO public.webcam_access (id, host, http_port, rtsp_port, "user", password, mikrotik_password) VALUES
    (test_id, 'replacement-' || test_id::text || '.invalid', 80, 554, 'replacement', 'synthetic-new-camera', 'synthetic-new-router');
  PERFORM webcam_replacement.record_probe(test_id, revision, 'lab', 'wrong-serial', check_lab);
  PERFORM webcam_replacement.record_probe(test_id, revision, 'site', 'NEW-200', check_lab);
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.activate(%L, %s, %L, %L, %L)',
    test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id))
  ), 'lab and site checks are required');
  PERFORM webcam_replacement.record_probe(test_id, revision, 'lab', 'NEW-200', check_lab);
  PERFORM webcam_replacement.record_probe(test_id, revision, 'site', 'NEW-200', check_lab || check_vpn);
  UPDATE webcam_replacement.probes SET checked_at = checked_at - interval '16 minutes'
  WHERE instance_id = test_id AND phase = 'site';
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.activate(%L, %s, %L, %L, %L)',
    test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id))
  ), 'lab and site checks are required');
  revision := webcam_replacement.configure_test(
    test_id, revision, lab, target, hardware, 'fixture/camera', 'fixture/router', profile
  );
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.record_probe(%L, %s, %L, %L, %L)',
    test_id, revision - 1, 'lab', 'NEW-200', check_lab
  ), 'no longer matches');
  PERFORM webcam_replacement.record_probe(test_id, revision, 'lab', 'NEW-200', check_lab);
  PERFORM webcam_replacement.record_probe(test_id, revision, 'site', 'NEW-200', check_lab || check_vpn);

  UPDATE public.webcam_details SET webcam_access_id = access_old WHERE id = details_second;
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.activate(%L, %s, %L, %L, %L)',
    test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id))
  ), 'details or access are shared');
  UPDATE public.webcam_details SET webcam_access_id = access_second WHERE id = details_second;
  UPDATE public.webcam_access SET rtsp_port = 8554 WHERE id = access_old;
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.activate(%L, %s, %L, %L, %L)',
    test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id))
  ), 'technical configuration changed');
  UPDATE public.webcam_access SET rtsp_port = 554 WHERE id = access_old;

  UPDATE public.webcam_software SET onvif_version = 'different' WHERE id = software_new;
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.activate(%L, %s, %L, %L, %L)',
    test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id))
  ), 'ONVIF version conflicts');
  IF (SELECT count(*) FROM public.webcam_hardware) <> 1 THEN
    RAISE EXCEPTION 'Failed activation left new hardware behind';
  END IF;
  UPDATE public.webcam_software SET onvif_version = '2.6' WHERE id = software_new;

  IF webcam_replacement.activate(test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id)))
    <> 'awaiting_live_checks' THEN RAISE EXCEPTION 'Wrong activation state'; END IF;
  PERFORM webcam_replacement.activate(test_id, revision, 'operator', test_id, (SELECT version FROM webcam_replacement.staged_access(test_id)));
  IF EXISTS (SELECT 1 FROM webcam_replacement.operations o WHERE o.id = test_id
    AND (o.original->'access' ?| ARRAY['password', 'mikrotik_password'])) THEN
    RAISE EXCEPTION 'Activation retained plaintext rollback credentials';
  END IF;
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.complete(%L, %L)', test_id, 'operator'
  ), 'Successful checks');
  PERFORM webcam_replacement.record_probe(test_id, revision, 'live', 'NEW-200', '{"stream":true,"snapshot":false}');
  PERFORM pg_temp.expect_error(format(
    'SELECT webcam_replacement.complete(%L, %L)', test_id, 'operator'
  ), 'Successful checks');

  IF NOT EXISTS (SELECT 1 FROM public.webcam_access WHERE id = access_old
    AND host = target->>'host' AND url_rtsp = '/resolved' AND password = 'synthetic-new-camera'
    AND public_static_ip = '203.0.113.8' AND gateway_ip IS NULL AND internet_router_host = '192.0.2.1')
    OR NOT EXISTS (SELECT 1 FROM public.webcam_details d WHERE id = details_old
      AND webcam_software_id = software_new AND webcam_params_snapshot_id = alternative_profile
      AND to_jsonb(d) - ARRAY['webcam_hardware_id','webcam_software_id','webcam_params_snapshot_id']
        = original_public_details - ARRAY['webcam_hardware_id','webcam_software_id','webcam_params_snapshot_id'])
    OR NOT EXISTS (SELECT 1 FROM public.webcam_details WHERE id = details_second AND webcam_software_id = software_old)
    OR NOT EXISTS (SELECT 1 FROM public.webcam_hardware WHERE id = hardware_old AND serial_number = 'PREVIOUS-100' AND wgo_id = 100)
    OR NOT EXISTS (SELECT 1 FROM public.webcams2 WHERE id = original_id AND slug = 'fixture' AND name = 'Original name')
    OR NOT EXISTS (SELECT 1 FROM public.webcam_status_logs WHERE webcam_id = original_id AND status = 'up')
    OR NOT EXISTS (SELECT 1 FROM public.webcam_downtime_schedules WHERE webcam_id = original_id AND name = 'Night')
    OR NOT EXISTS (SELECT 1 FROM public.encoders_webcams WHERE webcams_id = original_id AND encoder = 'encoder')
    OR NOT EXISTS (SELECT 1 FROM public.streamers_webcams WHERE webcams_id = original_id AND streamer = 'streamer')
  THEN RAISE EXCEPTION 'Activation changed preserved fields or failed to apply the selected configuration'; END IF;

  PERFORM webcam_replacement.record_probe(test_id, revision, 'live', 'NEW-200', '{"stream":true,"snapshot":true}');
  PERFORM webcam_replacement.complete(test_id, 'operator');
  PERFORM webcam_replacement.complete(test_id, 'operator');
  IF EXISTS (SELECT 1 FROM webcam_replacement.test_instances WHERE id = test_id)
    OR EXISTS (SELECT 1 FROM webcam_replacement.probes WHERE instance_id = test_id)
    OR NOT EXISTS (SELECT 1 FROM webcam_replacement.operations WHERE id = test_id
      AND live_checks->'checks' = '{"stream":true,"snapshot":true}')
  THEN RAISE EXCEPTION 'Verified temporary instance was not removed'; END IF;
  PERFORM webcam_replacement.rollback(test_id, 'operator');
  PERFORM webcam_replacement.rollback(test_id, 'operator');
  IF webcam_replacement.configuration(original_id) IS DISTINCT FROM original THEN
    RAISE EXCEPTION 'Rollback did not restore the original technical configuration';
  END IF;

  PERFORM webcam_replacement.begin_test(test_reuse, original_id, 'fixture-test', 'operator');
  target := (original->'access') - ARRAY['password','mikrotik_password'] || '{"url_rtsp":"/keep-router"}';
  revision := webcam_replacement.configure_test(test_reuse, 0, lab, target, hardware, 'fixture/camera');
  PERFORM webcam_replacement.record_probe(test_reuse, revision, 'lab', 'NEW-200', check_lab);
  PERFORM webcam_replacement.record_probe(test_reuse, revision, 'site', 'NEW-200', check_lab || check_vpn);
  INSERT INTO public.webcam_access (id, host, http_port, rtsp_port, "user", password) VALUES
    (test_reuse, 'replacement-' || test_reuse::text || '.invalid', 80, 554, 'replacement', 'synthetic-new-camera');
  PERFORM webcam_replacement.activate(test_reuse, revision, 'operator', test_reuse,
    (SELECT version FROM webcam_replacement.staged_access(test_reuse)));
  IF NOT EXISTS (SELECT 1 FROM public.webcam_access
    WHERE id = access_old AND host = '198.51.100.10' AND mikrotik_vpn_cert = 'fixture-old'
      AND mikrotik_password = 'synthetic-router-password'
  ) THEN RAISE EXCEPTION 'Reused MikroTik credentials and endpoint were changed'; END IF;
  PERFORM webcam_replacement.rollback(test_reuse, 'operator');
  PERFORM webcam_replacement.discard_test(test_reuse, 'operator');

  test_id := gen_random_uuid();
  PERFORM webcam_replacement.begin_test(test_id, original_id, 'fixture-test', 'operator');
  revision := webcam_replacement.configure_test(test_id, 0, lab, lab, hardware, 'fixture/camera');
  PERFORM webcam_replacement.record_probe(test_id, revision, 'lab', 'NEW-200', check_lab);
  PERFORM webcam_replacement.record_probe(test_id, revision, 'site', 'NEW-200', check_lab);
  INSERT INTO public.webcam_access (id, host, http_port, rtsp_port, "user", password) VALUES
    (test_id, 'replacement-' || test_id::text || '.invalid', 80, 554, 'replacement', 'synthetic-new-camera');
  PERFORM webcam_replacement.activate(test_id, revision, 'operator', test_id,
    (SELECT version FROM webcam_replacement.staged_access(test_id)));
  IF NOT EXISTS (SELECT 1 FROM public.webcam_access
    WHERE id = access_old AND vpn IS FALSE AND mikrotik_vpn_cert IS NULL AND mikrotik_password IS NULL
  ) THEN RAISE EXCEPTION 'Direct connection still has VPN configuration'; END IF;
  PERFORM webcam_replacement.rollback(test_id, 'operator');
  PERFORM webcam_replacement.discard_test(test_id, 'operator');
  RAISE NOTICE 'Webcam replacement lifecycle verified';
END;
$$;
