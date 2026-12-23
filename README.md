
Security Log Analyzer

A lightweight Python security log analysis tool that parses server access logs to detect Brute Force, SQL Injection, Path Traversal, and LLM Prompt Injection attacks. Detected alerts are persisted in a local SQLite database, and an aggregated incident summary is exported to JSON.

Technologies Used

• Python 3
• Regular Expressions (re)
• SQLite (sqlite3)
• JSON (json)

Features

• Parses structured HTTP server access logs (IP, METHOD, ENDPOINT, STATUS).
• Detects brute-force login attempts based on repeated 401 failures.
• Detects web attack signatures including SQL Injection and Path Traversal.
• Identifies LLM Prompt Injection patterns targeting /api/chat endpoints.
• Stores categorized alerts with severity levels in SQLite (alerts.db).
• Exports a structured summary report (security_report.json).

Assumptions

• Input logs follow the format: <IP> <HTTP_METHOD> <ENDPOINT> <STATUS_CODE> (e.g., 192.168.1.10 POST /api/login 401).
• Three or more failed login attempts (401) from the same IP are flagged as a Brute Force attack.
• Brute Force and SQL Injection alerts are classified as High severity; Path Traversal and Prompt Injection are classified as Medium severity.

How to Run

1. Ensure access.log is present in the project root directory.
2. Run the analyzer from your terminal:
bash
python log_analyser.py
Use code with caution.

Output Files

• alerts.db – SQLite database storing all detected security alerts with IP, threat type, severity, and endpoint.
• security_report.json – JSON summary containing total logs scanned, alert counts by threat type, and top suspicious IPs.