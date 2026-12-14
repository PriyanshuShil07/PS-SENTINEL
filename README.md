PS-SENTINEL

PS-SENTINEL is a full-stack defensive cybersecurity and threat intelligence suite combining a native C scoring engine, a concurrent Python/Flask backend, scikit-learn anomaly detection, and SQLite telemetry in a single browser-based SOC dashboard.

Core Modules

01 // Passive Web Security Posture Auditor

Grades target web endpoints (A+ to F) without intrusive active probing:

OWASP HTTP Headers: Inspects HSTS, Content-Security-Policy (flagging unsafe-inline, unsafe-eval, and wildcards), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, and COOP.

TLS/SSL & Certificate Health: Performs a live verified TLS handshake (using certifi) to report negotiated protocol, cipher suite, issuer, and certificate expiration countdown.

Hygiene & Disclosure Checks: Audits Set-Cookie flags (Secure, HttpOnly, SameSite), server/stack banner leaks, sensitive paths in robots.txt, and RFC 9116 /.well-known/security.txt.

Exportable Reports: One-click copy or download in Markdown (.md) and JSON (.json).

02 // Phishing URL & Email (.EML) Forensic Detector

URL Threat Analysis: Combines native C Shannon entropy, lexical risk scoring, and stack-allocated Levenshtein edit-distance brand typosquatting detection with a scikit-learn IsolationForest anomaly model and optional abuse.ch URLhaus checks.

Email (.EML) Forensics: Supports drag-and-drop RFC 822 .eml files or raw headers to detect From / Return-Path / Reply-To mismatches, verify live DNS SPF, DMARC, and MX records via dnspython, flag social-engineering urgency triggers, and automatically score embedded body links.

03 // Concurrent OSINT Threat Intelligence Dashboard

Parallel Reconnaissance: Uses ThreadPoolExecutor to query RDAP (domain age & registrar), crt.sh (Certificate Transparency subdomains), DNS (A, NS, MX, TXT), and Shodan InternetDB (open ports & known CVEs) simultaneously—with zero API keys required.

Optional Feed Enrichment: Supports AlienVault OTX and AbuseIPDB via .env.

1-Hour SQLite TTL Cache: Caches OSINT responses locally to speed up repeated lookups and avoid upstream rate limits (with a UI toggle to bypass cache).

04 // k-Anonymity Breach & Password Auditor

Native C Entropy & Pattern Engine: Calculates bit-level entropy with penalties for repeated characters, sequential runs, and common keyboard walks, plus estimated offline GPU crack time.

Privacy-Preserving Breach Check: Hashes passwords locally with SHA-1 and sends only the first 5 hex characters to the Have I Been Pwned (HIBP) Pwned Passwords Range API (Add-Padding enabled).

CSPRNG Passphrase Generator: Built-in client-side generator powered by window.crypto.getRandomValues.

Security & Architecture Highlights

Multi-Language Engine: Offloads entropy, lexical scoring, Levenshtein typosquatting, and password pattern math to a compiled C shared library (libcore.dylib / libcore.so) bridged via ctypes, with automatic Python fallback.

SSRF Guard: Blocks private (RFC 1918), loopback, link-local, multicast, and reserved IP ranges before making outbound requests.

XSS-Hardened UI: Escapes all untrusted external headers, DNS records, and .eml content prior to DOM rendering.

Zero-Retention Password Logging: SQLite logs only aggregate strength/breach counts—never plaintext passwords, full hashes, or 5-character prefixes.

Project Structure

ps-sentinel/
├── engine/
│   └── core_metrics.c          # Native C shared library (entropy, Levenshtein, password math)
├── database/
│   └── schema.sql              # SQLite telemetry tables & OSINT TTL index
├── backend/
│   └── app.py                  # Flask API, SSRF guard, ctypes bridge, ML model & parallel OSINT
├── frontend/
│   ├── templates/
│   │   └── index.html          # 5-tab SOC command dashboard
│   └── static/
│       ├── style.css           # Obsidian dark UI & SVG radial gauges
│       └── app.js              # XSS-safe renderer, .EML drag-drop, CSPRNG generator & exports
├── run.sh                      # One-command build & launch script (macOS / Linux)
├── requirements.txt            # Python dependencies
├── .env.example                # Optional API key configuration
└── README.md


Quick Start (macOS & Linux)

Option 1: One-Command Launch

chmod +x run.sh
./run.sh


Option 2: Manual Setup

Create a virtual environment and install dependencies:

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt


Compile the native C engine:

macOS:

clang -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.dylib


Linux:

gcc -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.so -lm


Start the server:

python3 backend/app.py


Open the dashboard:
Navigate to http://127.0.0.1:5001 in your browser. Use Alt+1 through Alt+5 to switch between tabs.

Optional API Keys (.env)

PS-SENTINEL works out of the box without any API keys. To enable additional threat intelligence feeds, copy .env.example to .env and add your free-tier keys:

OTX_API_KEY=
ABUSEIPDB_API_KEY=
URLHAUS_AUTH_KEY=
PORT=5001


Tech Stack

Native Engine: C (ctypes)

Backend & ML: Python 3, Flask, scikit-learn, NumPy, dnspython, requests, certifi

Database: SQLite

Frontend: HTML5, CSS3, Vanilla JavaScript, Web Crypto API, SVG

Disclaimer

PS-SENTINEL is built strictly for defensive security auditing, passive posture assessment, and educational research. Only scan domains and systems you own or have explicit authorization to assess.

PS-SENTINEL // Engineered by Priyanshu Shil · P·S Core
