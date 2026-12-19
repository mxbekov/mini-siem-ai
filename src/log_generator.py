import os
import random
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import psycopg2
from psycopg2.extras import execute_values

load_dotenv()

DB_HOST = os.getenv("POSTGRES_HOST", "127.0.0.1")
DB_PORT = os.getenv("POSTGRES_PORT", "5432")
DB_NAME = os.getenv("POSTGRES_DB")
DB_USER = os.getenv("POSTGRES_USER")
DB_PASS = os.getenv("POSTGRES_PASSWORD")

INTERNAL_IPS = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "10.0.0.12"]
ATTACKER_IPS = ["185.220.101.42", "45.155.205.99", "91.240.118.172", "103.145.13.50"]
SCANNER_IPS = ["198.51.100.23", "203.0.113.77"]
NORMAL_USERS = ["berkay", "deploy", "svc_backup"]
TARGET_USERS = ["root", "admin", "ubuntu", "postgres", "test"]


def generate_log_entry(now: datetime) -> tuple:
    offset_seconds = random.randint(0, 7 * 24 * 3600)
    event_time = now - timedelta(seconds=offset_seconds)
    roll = random.random()

    if roll < 0.40:
        # SSH brute-force denemeleri
        ip = random.choice(ATTACKER_IPS)
        user = random.choice(TARGET_USERS)
        return (
            event_time, ip, 22, user, "sshd",
            "SSH_FAILED_LOGIN", "HIGH", "FAILED",
            f"Failed password for {user} from {ip} port {random.randint(30000, 65000)} ssh2"
        )
    elif roll < 0.65:
        # Basarili SSH girisleri (normal trafik)
        ip = random.choice(INTERNAL_IPS)
        user = random.choice(NORMAL_USERS)
        return (
            event_time, ip, 22, user, "sshd",
            "SSH_SUCCESS_LOGIN", "LOW", "SUCCESS",
            f"Accepted publickey for {user} from {ip} port {random.randint(30000, 65000)} ssh2"
        )
    elif roll < 0.80:
        # Port taramasi (Firewall drop)
        ip = random.choice(SCANNER_IPS)
        port = random.choice([21, 23, 80, 443, 3306, 5432, 6379, 8080])
        return (
            event_time, ip, port, None, "ufw",
            "PORT_SCAN", "MEDIUM", "BLOCKED",
            f"[UFW BLOCK] SRC={ip} DST=10.0.0.2 PROTO=TCP DPT={port}"
        )
    elif roll < 0.90:
        # Web SQL Injection denemesi
        ip = random.choice(ATTACKER_IPS)
        return (
            event_time, ip, 443, None, "nginx",
            "WEB_SQLI_ATTEMPT", "CRITICAL", "BLOCKED",
            f'GET /login?user=admin%27%20OR%201=1-- HTTP/1.1" 403 from {ip}'
        )
    elif roll < 0.96:
        # Yetkisiz sudo denemesi
        ip = random.choice(INTERNAL_IPS)
        user = random.choice(NORMAL_USERS)
        return (
            event_time, ip, 22, user, "sudo",
            "SUDO_FAILURE", "HIGH", "FAILED",
            f"{user} : 3 incorrect password attempts ; TTY=pts/0 ; COMMAND=/bin/cat /etc/shadow"
        )
    else:
        # Normal web trafigi
        ip = random.choice(INTERNAL_IPS)
        return (
            event_time, ip, 443, None, "nginx",
            "WEB_ACCESS", "LOW", "ALLOWED",
            f'GET /api/v1/health HTTP/1.1" 200 from {ip}'
        )


def main(count: int = 500) -> None:
    now = datetime.now(timezone.utc)
    rows = [generate_log_entry(now) for _ in range(count)]

    insert_sql = """
        INSERT INTO security_logs (
            event_time, source_ip, destination_port, username,
            service, event_type, severity, status, raw_message
        ) VALUES %s
    """

    conn = psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASS,
    )

    try:
        with conn:
            with conn.cursor() as cur:
                execute_values(cur, insert_sql, rows)
        print(f"Basariyla {len(rows)} adet log kaydi eklendi.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
