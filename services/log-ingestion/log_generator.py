"""
Simulated Enterprise Log Generator
Generates realistic attack and normal traffic logs
"""
import random
import time
import json
import requests
from datetime import datetime, timezone
from typing import Optional

API_URL = "http://localhost:8000/ingest-log"

NORMAL_IPS = [f"192.168.{random.randint(1,10)}.{random.randint(1,254)}" for _ in range(50)]
ATTACK_IPS = [
    "185.220.101.45", "45.33.32.156", "198.199.100.24",
    "77.88.55.66", "103.22.200.179", "91.108.56.100",
    "172.245.88.23", "159.65.220.108", "104.131.78.51"
]
INTERNAL_IPS = [f"10.0.{i}.{j}" for i in range(1, 5) for j in range(1, 20)]
USERNAMES = ["admin", "root", "user", "oracle", "postgres", "ubuntu", "ec2-user", "pi"]
WEB_PATHS = ["/", "/login", "/api/v1/users", "/admin", "/wp-login.php",
             "/phpmyadmin", "/.env", "/config", "/api/health"]
HTTP_METHODS = ["GET", "POST", "PUT", "DELETE"]
HTTP_CODES = [200, 200, 200, 200, 301, 400, 401, 403, 404, 500]
PORTS = [22, 80, 443, 3306, 5432, 6379, 8080, 8443, 27017]


def ts():
    return datetime.now(timezone.utc).isoformat()


def gen_ssh_log(attack=False):
    src = random.choice(ATTACK_IPS) if attack else random.choice(NORMAL_IPS)
    user = random.choice(USERNAMES)
    success = False if attack else random.random() > 0.2
    status = "Failed" if (attack or not success) else "Accepted"
    return {
        "timestamp": ts(),
        "source_ip": src,
        "destination_ip": random.choice(INTERNAL_IPS),
        "event_type": "ssh_auth",
        "status": status,
        "username": user,
        "port": 22,
        "raw_log": f"sshd[{random.randint(1000,9999)}]: {status} password for {user} from {src} port {random.randint(30000,65535)} ssh2"
    }


def gen_web_log(attack=False):
    src = random.choice(ATTACK_IPS) if attack else random.choice(NORMAL_IPS)
    method = "GET" if not attack else random.choice(["GET", "POST"])
    path = random.choice(["/wp-login.php", "/.env", "/admin", "/phpmyadmin"]) if attack else random.choice(WEB_PATHS)
    code = random.choice([401, 403, 404]) if attack else random.choice(HTTP_CODES)
    size = random.randint(100, 5000)
    ua = "python-requests/2.28" if attack else "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
    return {
        "timestamp": ts(),
        "source_ip": src,
        "destination_ip": "10.0.1.80",
        "event_type": "http_request",
        "status": str(code),
        "method": method,
        "path": path,
        "response_size": size,
        "port": 80,
        "raw_log": f'{src} - - [{datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {path} HTTP/1.1" {code} {size} "-" "{ua}"'
    }


def gen_firewall_log(attack=False):
    src = random.choice(ATTACK_IPS) if attack else random.choice(NORMAL_IPS)
    dst_port = random.choice([22, 3389, 445, 1433, 3306]) if attack else random.choice(PORTS)
    action = "BLOCK" if attack else random.choice(["ALLOW", "ALLOW", "BLOCK"])
    proto = random.choice(["TCP", "UDP"])
    return {
        "timestamp": ts(),
        "source_ip": src,
        "destination_ip": random.choice(INTERNAL_IPS),
        "event_type": "firewall",
        "status": action,
        "protocol": proto,
        "port": dst_port,
        "raw_log": f"FIREWALL {action} {proto} src={src} dst={random.choice(INTERNAL_IPS)} dport={dst_port} sport={random.randint(30000,65535)}"
    }


def gen_network_flow(attack=False):
    src = random.choice(ATTACK_IPS) if attack else random.choice(NORMAL_IPS)
    bytes_sent = random.randint(100000, 10000000) if attack else random.randint(100, 50000)
    duration = random.uniform(0.1, 2.0) if attack else random.uniform(1.0, 300.0)
    dst_port = random.randint(1, 1024) if attack else random.choice(PORTS)
    return {
        "timestamp": ts(),
        "source_ip": src,
        "destination_ip": random.choice(INTERNAL_IPS),
        "event_type": "network_flow",
        "status": "complete",
        "bytes_sent": bytes_sent,
        "duration": round(duration, 3),
        "port": dst_port,
        "raw_log": f"FLOW src={src} dst={random.choice(INTERNAL_IPS)} dport={dst_port} bytes={bytes_sent} duration={duration:.3f}s"
    }


ATTACK_SCENARIOS = {
    "brute_force": lambda: [gen_ssh_log(attack=True) for _ in range(random.randint(5, 20))],
    "port_scan": lambda: [gen_firewall_log(attack=True) for _ in range(random.randint(10, 30))],
    "web_attack": lambda: [gen_web_log(attack=True) for _ in range(random.randint(5, 15))],
    "ddos": lambda: [gen_network_flow(attack=True) for _ in range(random.randint(20, 50))],
    "credential_stuffing": lambda: [gen_web_log(attack=True) for _ in range(random.randint(10, 25))],
}


def send_log(log: dict, dry_run=False):
    if dry_run:
        print(json.dumps(log, indent=2))
        return True
    try:
        r = requests.post(API_URL, json=log, timeout=5)
        return r.status_code == 200
    except Exception as e:
        print(f"[ERROR] Failed to send log: {e}")
        return False


def run_generator(dry_run=False, interval=0.5):
    print(f"[*] Starting log generator (dry_run={dry_run})")
    attack_countdown = random.randint(10, 30)
    gen_count = 0

    while True:
        attack_countdown -= 1
        is_attack_burst = attack_countdown <= 0

        if is_attack_burst:
            scenario = random.choice(list(ATTACK_SCENARIOS.keys()))
            logs = ATTACK_SCENARIOS[scenario]()
            print(f"[!] ATTACK SCENARIO: {scenario} - {len(logs)} events")
            for log in logs:
                log["scenario"] = scenario
                send_log(log, dry_run)
                gen_count += 1
                time.sleep(0.05)
            attack_countdown = random.randint(15, 40)
        else:
            log_fn = random.choice([gen_ssh_log, gen_web_log, gen_firewall_log, gen_network_flow])
            log = log_fn(attack=False)
            send_log(log, dry_run)
            gen_count += 1

        if gen_count % 100 == 0:
            print(f"[*] Sent {gen_count} logs total")

        time.sleep(interval)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--interval", type=float, default=0.3)
    args = parser.parse_args()
    run_generator(dry_run=args.dry_run, interval=args.interval)
