-- 002: allow the severity "critical" for alerts such as a successful login after a brute-force attack.
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_severity_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_severity_check
    CHECK (severity IN ('low', 'medium', 'high', 'critical'));
