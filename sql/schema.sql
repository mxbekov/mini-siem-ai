CREATE TABLE IF NOT EXISTS security_logs (
    id BIGSERIAL PRIMARY KEY,
    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_ip INET NOT NULL,
    destination_port INTEGER NOT NULL CHECK (destination_port BETWEEN 1 AND 65535),
    username VARCHAR(100),
    service VARCHAR(50) NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    severity VARCHAR(10) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status VARCHAR(20) NOT NULL CHECK (status IN ('ALLOWED', 'BLOCKED', 'FAILED', 'SUCCESS')),
    raw_message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_logs_event_time
    ON security_logs (event_time DESC);

CREATE INDEX IF NOT EXISTS idx_security_logs_source_ip
    ON security_logs (source_ip);

CREATE INDEX IF NOT EXISTS idx_security_logs_event_type_severity
    ON security_logs (event_type, severity);
