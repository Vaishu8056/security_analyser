import re
import sqlite3
import json
from collections import Counter

def parse_log_line(line):
    pattern=r"(\d+\.\d+\.\d+\.\d+)\s+(GET|POST)\s+(.+)\s+(\d{3})"
    match=re.search(pattern,line)
    if(match):
        return{
            "ip":match.group(1),
            "method":match.group(2),
            "endpoint":match.group(3),
            "status":int(match.group(4))
        }
    return None

def detect_brute_force(logs):
    failed_attempts=Counter()
    for log in logs:
        if log["endpoint"]=="/api/login" and log["status"]==401:
            failed_attempts[log["ip"]]+=1
    suspicious_ips=[]
    for ip,count in failed_attempts.items():
        if count>=3:
             suspicious_ips.append(ip)
    return  suspicious_ips

def detect_web_attacks(logs):
    alerts = []

    sql_patterns = [
        r"'\s*OR\s+1\s*=\s*1",
        r"UNION\s+SELECT"
    ]

    path_patterns = [
        r"\.\./",
        r"/etc/passwd"
    ]

    for log in logs:
        endpoint = log["endpoint"]

        for pattern in sql_patterns:
            if re.search(pattern, endpoint, re.IGNORECASE):
                alerts.append({
                    "ip": log["ip"],
                    "threat": "SQL Injection",
                    "endpoint": endpoint
                })
                break

        for pattern in path_patterns:
            if re.search(pattern, endpoint, re.IGNORECASE):
                alerts.append({
                    "ip": log["ip"],
                    "threat": "Path Traversal",
                    "endpoint": endpoint
                })
                break

    return alerts

def detect_prompt_injection(logs):
    alerts = []

    prompt_patterns = [
        r"ignore previous instructions",
        r"reveal system prompt"
    ]

    for log in logs:
        if "/api/chat" in log["endpoint"]:
            for pattern in prompt_patterns:
                if re.search(pattern, log["endpoint"], re.IGNORECASE):
                    alerts.append({
                        "ip": log["ip"],
                        "threat": "Prompt Injection",
                        "endpoint": log["endpoint"]
                    })
                    break

    return alerts

def save_alerts_to_db(alerts):
    connection = sqlite3.connect("alerts.db")

    connection.execute("""
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            threat_type TEXT,
            severity TEXT,
            endpoint TEXT
        )
    """)
    connection.execute("DELETE FROM alerts")

    for alert in alerts:
        severity = "High" if alert["threat"] in ["Brute Force", "SQL Injection"] else "Medium"

        connection.execute(
            "INSERT INTO alerts(ip, threat_type, severity, endpoint) VALUES(?, ?, ?, ?)",
            (alert["ip"], alert["threat"], severity, alert["endpoint"])
        )

    connection.commit()
    connection.close()
def export_json_report(logs, alerts):
    suspicious_ips = Counter(alert["ip"] for alert in alerts)

    failed_logins = Counter(
        log["ip"]
        for log in logs
        if log["endpoint"] == "/api/login" and log["status"] == 401
    )

    threat_counts = Counter(alert["threat"] for alert in alerts)

    report = {
        "total_logs_scanned": len(logs),
        "total_alerts_triggered": len(alerts),
        "top_suspicious_ips": suspicious_ips.most_common(5),
        "failed_login_attempts": dict(failed_logins),
        "threat_counts": dict(threat_counts)
    }

    with open("security_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("JSON security report generated successfully!")
logs=[]
with open("acess.log","r") as file:
    for line in file:
        result=parse_log_line(line)
        if(result):
            logs.append(result)
print("Total logs parsed:",len(logs))
suspicious_ips=detect_brute_force(logs)
print("Brute-force suspicious_ip",suspicious_ips)  

web_alerts = detect_web_attacks(logs)

print("Web attack alerts:", web_alerts)

prompt_alerts = detect_prompt_injection(logs)

print("Prompt injection alerts:", prompt_alerts)

all_alerts = []

all_alerts.extend(web_alerts)
all_alerts.extend(prompt_alerts)

for ip in suspicious_ips:
    all_alerts.append({
        "ip": ip,
        "threat": "Brute Force",
        "endpoint": "/api/login"
    })

save_alerts_to_db(all_alerts)
print("Security alerts saved to database successfully!")


print("Total security alerts:", len(all_alerts))
export_json_report(logs, all_alerts)

connection = sqlite3.connect("alerts.db")

records = connection.execute(
    "SELECT * FROM alerts"
).fetchall()

print("\nRecords stored in database:")

for record in records:
    print(record)

connection.close()
