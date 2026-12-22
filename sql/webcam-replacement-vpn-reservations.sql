BEGIN;

CREATE TABLE webcam_replacement.vpn_reservations (
  instance_id uuid PRIMARY KEY REFERENCES webcam_replacement.test_instances ON DELETE CASCADE,
  device_name text NOT NULL UNIQUE,
  certificate text NOT NULL UNIQUE
);
REVOKE ALL ON webcam_replacement.vpn_reservations FROM PUBLIC;

COMMIT;
