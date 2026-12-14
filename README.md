# PS-SENTINEL v2

Full-stack defensive cybersecurity and threat intelligence suite (**P·S Architecture**) combining a native **C** scoring engine, concurrent **Python/Flask** backend, supervised **scikit-learn** `RandomForest` classifier with explainability, **SQLite** telemetry & drift tracking, and an XSS-hardened **HTML/CSS/JS** SOC dashboard.

## Modules & Features
- **00 // Command Overview & Full Target Sweep** — Runs Web Posture, Phishing ML, and OSINT Recon concurrently to calculate a unified Trust Score.
- **01 // Passive Web Posture Auditor** — OWASP headers, CSP checks, TLS cipher & expiry (`certifi`), DNS CAA records, redirect chains, `robots.txt`, `security.txt`, historical scan drift diffing, and Executive PDF/MD/JSON exports.
- **02 // Phishing URL, `.EML` Forensics & Bulk Batch Scanner** — C Levenshtein brand typosquatting, `RandomForest` ML explainability, SPF/DMARC/MTA-STS email verification, and concurrent 50-URL batch scanning with CSV export.
- **03 // Concurrent OSINT & Attack-Surface Graph** — Parallel RDAP, `crt.sh`, DNS, Shodan InternetDB ports/CVEs, 1-hour SQLite TTL cache, historical drift diffing, and an interactive HTML5 Canvas node graph.
- **04 // k-Anonymity Breach & Password Auditor** — C bit-entropy & pattern penalties, GPU crack-time estimate, HIBP k-Anonymity lookup, and CSPRNG passphrase generator.
- **05 // Static File & Malware Hash Triage** — Zero-execution C byte entropy (>7.2 packed detection), magic-byte vs. extension spoofing check, printable IOC extraction, and hash-only MalwareBazaar/VirusTotal lookup.
- **06 // JWT & Token Security Auditor** — Local Base64URL decode checking `alg: none`, unsigned tokens, missing/expired `exp`, remote key URLs (`jku`/`x5u`), and PII leaks.
- **Feeds & API Keys Modal + CLI + Docker** — Live feed health checker, `sentinel_cli.py`, and production `Dockerfile` with Gunicorn.

## Quick Start (macOS / Linux)
```bash
chmod +x run.sh
./run.sh
```
Open `http://127.0.0.1:5001` in your browser.
*(Optional: `pip install weasyprint` enables native PDF rendering; without it, Executive Reports export as print-ready HTML.)*

## CLI Usage
```bash
python3 sentinel_cli.py web https://github.com
python3 sentinel_cli.py phish http://paypa1-secure.xyz/login
python3 sentinel_cli.py osint github.com
```
