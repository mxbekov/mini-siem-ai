-- 1. En cok basarisiz SSH girisi yapan IP adresleri
SELECT source_ip, COUNT(*) AS failed_attempts
FROM security_logs
WHERE event_type = 'SSH_FAILED_LOGIN'
GROUP BY source_ip
ORDER BY failed_attempts DESC;

-- 2. En yeni 10 CRITICAL/HIGH olay
SELECT event_time, source_ip, event_type, severity, status 
FROM security_logs 
WHERE severity IN ('HIGH', 'CRITICAL')
ORDER BY severity ASC, event_time DESC 
LIMIT 10;

-- 3. 50'den fazla basarisiz SSH girisi yapan IP adresleri
SELECT source_ip, COUNT(*) AS failed_attempts 
FROM security_logs 
WHERE event_type = 'SSH_FAILED_LOGIN' 
GROUP BY source_ip 
HAVING COUNT(*) > 50 
ORDER BY failed_attempts DESC;

-- 4. Port taramasi yapan IP'lerin toplam ve benzersiz port sayisi
SELECT
 source_ip,
 COUNT(*) AS total_scans,
 COUNT(DISTINCT destination_port) AS unique_ports 
FROM security_logs 
WHERE event_type = 'PORT_SCAN' 
GROUP BY source_ip 
ORDER BY unique_ports DESC;

-- 5. Gun bazinda toplam olay sayisi
SELECT
    DATE_TRUNC('day', event_time) AS event_day,
    COUNT(*) AS total_events
FROM security_logs
GROUP BY event_day
ORDER BY event_day DESC;
