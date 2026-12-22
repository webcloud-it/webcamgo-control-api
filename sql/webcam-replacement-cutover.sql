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
  rollback_credentials text NOT NULL,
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

COMMIT;
