import ctypes
import email
from email import policy
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import socket
import sqlite3
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import numpy as np
import requests
from flask import Flask, jsonify, render_template, request
from sklearn.ensemble import IsolationForest

try:
    import certifi
    CA_BUNDLE = certifi.where()
except ImportError:
    CA_BUNDLE = None

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "ps_sentinel.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
ENGINE_DIR = BASE_DIR / "engine"

OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "frontend" / "templates"),
    static_folder=str(BASE_DIR / "frontend" / "static"),
)


# ---------------------------------------------------------------------------
# Native C Library Bridge (with automatic Python fallback)
# ---------------------------------------------------------------------------
class NativeEngine:
    def __init__(self):
        self.lib = None
        self.active = False
        sys_name = platform.system()
        lib_name = (
            "libcore.dylib"
            if sys_name == "Darwin"
            else "core.dll"
            if sys_name == "Windows"
            else "libcore.so"
        )
        lib_path = ENGINE_DIR / lib_name
        if lib_path.exists():
            try:
                self.lib = ctypes.CDLL(str(lib_path))
                self.lib.calc_shannon_entropy.argtypes = [ctypes.c_char_p]
                self.lib.calc_shannon_entropy.restype = ctypes.c_double

                self.lib.score_url_lexical.argtypes = [ctypes.c_char_p]
                self.lib.score_url_lexical.restype = ctypes.c_int

                self.lib.detect_brand_typosquat.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_char_p,
                    ctypes.c_int,
                ]
                self.lib.detect_brand_typosquat.restype = ctypes.c_int

                self.lib.calc_password_metrics.argtypes = [
                    ctypes.c_char_p,
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.POINTER(ctypes.c_int),
                ]
                self.lib.calc_password_metrics.restype = None
                self.active = True
            except OSError:
                self.active = False

    def shannon_entropy(self, text: str) -> float:
        if self.active:
            return float(self.lib.calc_shannon_entropy(text.encode("utf-8", errors="ignore")))
        if not text:
            return 0.0
        freq = {ch: text.count(ch) for ch in set(text)}
        n = len(text)
        return -sum((c / n) * math.log2(c / n) for c in freq.values())

    def url_lexical_score(self, url: str) -> int:
        if self.active:
            return int(self.lib.score_url_lexical(url.encode("utf-8", errors="ignore")))
        score = 0
        low = url.lower()
        if len(url) > 75:
            score += 18
        if "@" in url or "xn--" in low:
            score += 25
        if url.count("-") >= 4 or url.count(".") >= 5:
            score += 15
        for token in ("login", "verify", "secure", "update", "account", "wallet", "bank", "kyc"):
            if token in low:
                score += 7
        return min(score, 100)

    def detect_typosquat(self, host: str):
        if not host:
            return 0, ""
        if self.active:
            buf = ctypes.create_string_buffer(64)
            dist = int(
                self.lib.detect_brand_typosquat(host.encode("utf-8", errors="ignore"), buf, 64)
            )
            return dist, buf.value.decode("utf-8", errors="ignore")
        return 0, ""

    def password_metrics(self, pwd: str):
        if self.active:
            ent = ctypes.c_double(0.0)
            pen = ctypes.c_int(0)
            self.lib.calc_password_metrics(
                pwd.encode("utf-8", errors="ignore"),
                ctypes.byref(ent),
                ctypes.byref(pen),
            )
            return round(ent.value, 2), int(pen.value)
        if not pwd:
            return 0.0, 0
        pool = (
            (26 if any(c.islower() for c in pwd) else 0)
            + (26 if any(c.isupper() for c in pwd) else 0)
            + (10 if any(c.isdigit() for c in pwd) else 0)
            + (32 if any(not c.isalnum() for c in pwd) else 0)
        )
        raw = len(pwd) * math.log2(max(pool, 1))
        penalty = sum(4 for i in range(1, len(pwd)) if pwd[i] == pwd[i - 1])
        return round(max(0.0, raw - penalty), 2), penalty


c_engine = NativeEngine()


# ---------------------------------------------------------------------------
# IsolationForest ML URL Anomaly Model
# ---------------------------------------------------------------------------
def build_url_anomaly_model() -> IsolationForest:
    rng = np.random.default_rng(2026)
    benign = np.column_stack([
        rng.normal(34, 11, 300).clip(12, 68),
        rng.normal(3.65, 0.32, 300).clip(2.6, 4.35),
        rng.poisson(2, 300).clip(1, 4),
        rng.poisson(1, 300).clip(0, 3),
        rng.poisson(1, 300).clip(0, 5),
        rng.normal(6, 4, 300).clip(0, 18),
    ])
    model = IsolationForest(n_estimators=120, contamination=0.07, random_state=2026)
    model.fit(benign)
    return model


url_ml_model = build_url_anomaly_model()


# ---------------------------------------------------------------------------
# Database & Security Helpers
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with get_db() as conn, open(SCHEMA_PATH, "r", encoding="utf-8") as f:
        conn.executescript(f.read())


init_db()


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    low = raw.lower()
    if low.startswith("https://"):
        return "https://" + raw[8:]
    if low.startswith("http://"):
        return "http://" + raw[7:]
    return "https://" + raw


def check_ssrf_safe(hostname: str):
    """Block private, loopback, link-local, and metadata IPs to prevent SSRF."""
    if not hostname:
        return False, "Missing hostname."
    lower_host = hostname.lower()
    if lower_host in ("localhost", "localhost.localdomain"):
        return False, "SSRF Guard: Localhost targets are blocked."

    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_obj = ipaddress.ip_address(info[4][0])
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                return False, f"SSRF Guard: Non-public IP ({ip_obj}) is blocked."
        return True, None
    except socket.gaierror:
        return False, "DNS resolution failed for target host."


def create_tls_context() -> ssl.SSLContext:
    """Create a verified SSL context using certifi on macOS to prevent false cert errors."""
    if CA_BUNDLE:
        return ssl.create_default_context(cafile=CA_BUNDLE)
    return ssl.create_default_context()


def format_crack_time(entropy_bits: float) -> str:
    """Estimate offline brute-force time at 10^10 guesses/sec (modern GPU cluster)."""
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2.0 ** (entropy_bits - 1.0)) / 1e10
    if seconds < 1:
        return "< 1 second"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    years = seconds / 31536000
    if years < 1e6:
        return f"{years:,.1f} years"
    if years < 1e9:
        return f"{years / 1e6:.1f} million years"
    return "Billions+ years"


# ---------------------------------------------------------------------------
# Routes: Frontend, Overview & Telemetry Management
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", c_engine_active=c_engine.active)


@app.route("/api/overview", methods=["GET"])
def api_overview():
    with get_db() as conn:
        web_rows = [dict(r) for r in conn.execute("SELECT * FROM web_scans ORDER BY id DESC LIMIT 8")]
        phish_rows = [dict(r) for r in conn.execute("SELECT * FROM phishing_logs ORDER BY id DESC LIMIT 8")]
        osint_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, query_target, target_type, exposure_score, created_at "
                "FROM osint_cache ORDER BY id DESC LIMIT 8"
            )
        ]

        web_count = conn.execute("SELECT COUNT(*) FROM web_scans").fetchone()[0]
        web_avg = conn.execute("SELECT AVG(score) FROM web_scans").fetchone()[0]
        phish_count = conn.execute("SELECT COUNT(*) FROM phishing_logs").fetchone()[0]
        phish_high = conn.execute("SELECT COUNT(*) FROM phishing_logs WHERE verdict = 'HIGH RISK'").fetchone()[0]
        osint_count = conn.execute("SELECT COUNT(*) FROM osint_cache").fetchone()[0]
        pwd_count = conn.execute("SELECT COUNT(*) FROM password_audits").fetchone()[0]
        pwd_pwned = conn.execute("SELECT COUNT(*) FROM password_audits WHERE pwned_count > 0").fetchone()[0]

    return jsonify({
        "c_engine_active": c_engine.active,
        "otx_enabled": bool(OTX_API_KEY),
        "abuseipdb_enabled": bool(ABUSEIPDB_API_KEY),
        "urlhaus_enabled": bool(URLHAUS_AUTH_KEY),
        "stats": {
            "total_scans": web_count + phish_count + osint_count + pwd_count,
            "web_count": web_count,
            "web_avg_score": round(web_avg, 1) if web_avg is not None else None,
            "phish_count": phish_count,
            "high_risk_phish": phish_high,
            "osint_count": osint_count,
            "pwd_count": pwd_count,
            "compromised_pwds": pwd_pwned,
        },
        "recent_web": web_rows,
        "recent_phish": phish_rows,
        "recent_osint": osint_rows,
    })


@app.route("/api/history", methods=["DELETE"])
def clear_history():
    with get_db() as conn:
        conn.execute("DELETE FROM web_scans")
        conn.execute("DELETE FROM phishing_logs")
        conn.execute("DELETE FROM osint_cache")
        conn.execute("DELETE FROM password_audits")
    return jsonify({"status": "cleared"})


# ---------------------------------------------------------------------------
# Module 1: Passive Web Vulnerability & Posture Scanner
# ---------------------------------------------------------------------------
@app.route("/api/scan/web", methods=["POST"])
def scan_web_posture():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "").strip()
    if not raw_url:
        return jsonify({"error": "Target URL is required."}), 400

    target_url = normalize_url(raw_url)
    parsed = urlparse(target_url)
    hostname = parsed.hostname
    if not hostname:
        return jsonify({"error": "Invalid URL format."}), 400

    safe, err = check_ssrf_safe(hostname)
    if not safe:
        return jsonify({"error": err}), 403

    score = 100
    findings = []
    missing_headers = []
    present_headers = {}
    cookie_issues = []

    try:
        resp = requests.get(
            target_url,
            timeout=7,
            allow_redirects=True,
            verify=CA_BUNDLE if CA_BUNDLE else True,
            headers={"User-Agent": "PS-SENTINEL-PassiveAuditor/2.1"},
        )
    except requests.RequestException as exc:
        return jsonify({"error": f"Connection failed: {exc}"}), 502

    headers = {k.lower(): v for k, v in resp.headers.items()}
    required_headers = {
        "strict-transport-security": ("HSTS", 14),
        "content-security-policy": ("CSP", 18),
        "x-content-type-options": ("X-Content-Type-Options", 10),
        "x-frame-options": ("X-Frame-Options", 10),
        "referrer-policy": ("Referrer-Policy", 7),
        "permissions-policy": ("Permissions-Policy", 6),
        "cross-origin-opener-policy": ("COOP", 5),
    }

    for hdr_key, (label, penalty) in required_headers.items():
        if hdr_key in headers:
            val = headers[hdr_key]
            present_headers[label] = val
            if hdr_key == "content-security-policy":
                if "unsafe-inline" in val.lower() or "unsafe-eval" in val.lower():
                    score -= 6
                    findings.append("CSP includes 'unsafe-inline' or 'unsafe-eval', weakening XSS mitigation.")
                if "*" in val.split():
                    score -= 5
                    findings.append("CSP uses wildcard '*' source directives.")
        else:
            missing_headers.append(label)
            score -= penalty
            findings.append(f"Missing OWASP response header: {label}")

    disclosed = {}
    for leak_hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if leak_hdr in headers:
            disclosed[leak_hdr] = headers[leak_hdr]
            score -= 4
            findings.append(f"Banner disclosure via '{leak_hdr}': {headers[leak_hdr]}")

    raw_cookies = resp.headers.get("Set-Cookie", "")
    if raw_cookies:
        low_c = raw_cookies.lower()
        if "secure" not in low_c:
            score -= 5
            cookie_issues.append("Missing Secure flag")
            findings.append("Set-Cookie header lacks 'Secure' flag.")
        if "httponly" not in low_c:
            score -= 5
            cookie_issues.append("Missing HttpOnly flag")
            findings.append("Set-Cookie header lacks 'HttpOnly' flag.")
        if "samesite" not in low_c:
            score -= 4
            cookie_issues.append("Missing SameSite attribute")
            findings.append("Set-Cookie header lacks 'SameSite' protection.")

    final_parsed = urlparse(resp.url)
    is_https = final_parsed.scheme.lower() == "https"
    tls_info = {
        "version": "HTTPS (TLS Check Pending)" if is_https else "HTTP (Unencrypted)",
        "cipher": "None",
        "issuer": "N/A",
        "days_remaining": None,
    }

    if is_https:
        safe_final, _ = check_ssrf_safe(final_parsed.hostname)
        if safe_final:
            try:
                ctx = create_tls_context()
                with socket.create_connection((final_parsed.hostname, final_parsed.port or 443), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=final_parsed.hostname) as ssock:
                        tls_info["version"] = ssock.version() or "HTTPS (Unknown TLS)"
                        cipher_tuple = ssock.cipher()
                        tls_info["cipher"] = cipher_tuple[0] if cipher_tuple else "Unknown"
                        cert = ssock.getpeercert()
                        issuer_dict = dict(x[0] for x in cert.get("issuer", ()) if x)
                        tls_info["issuer"] = issuer_dict.get(
                            "organizationName",
                            issuer_dict.get("commonName", "Unknown"),
                        )
                        not_after = cert.get("notAfter")
                        if not_after:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                                tzinfo=timezone.utc
                            )
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
                            tls_info["days_remaining"] = days_left
                            if days_left < 20:
                                score -= 12
                                findings.append(f"TLS certificate expires in {days_left} days.")
                        if tls_info["version"] in ("TLSv1", "TLSv1.1"):
                            score -= 20
                            findings.append(f"Deprecated TLS protocol negotiated: {tls_info['version']}.")
            except Exception as tls_exc:
                tls_info["version"] = "HTTPS (TLS Inspection Failed)"
                score -= 15
                findings.append(f"TLS handshake inspection warning: {tls_exc}")
    else:
        score -= 25
        findings.append("Endpoint served over unencrypted HTTP without HTTPS redirect.")

    origin = f"{final_parsed.scheme}://{final_parsed.netloc}"
    has_security_txt = False
    robots_alerts = []
    try:
        sec_resp = requests.get(
            f"{origin}/.well-known/security.txt",
            timeout=4,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if sec_resp.status_code == 200 and "contact:" in sec_resp.text.lower():
            has_security_txt = True
    except requests.RequestException:
        pass

    if not has_security_txt:
        findings.append("No RFC 9116 /.well-known/security.txt disclosure policy found.")

    try:
        rob_resp = requests.get(
            f"{origin}/robots.txt",
            timeout=4,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if rob_resp.status_code == 200 and "disallow:" in rob_resp.text.lower():
            sensitive_keys = ("admin", "backup", "config", ".env", "private", "db", "staging", "secret", "cpanel")
            for line in rob_resp.text.splitlines():
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if any(k in path.lower() for k in sensitive_keys):
                        robots_alerts.append(path)
            if robots_alerts:
                score -= 5
                findings.append(f"robots.txt advertises potentially sensitive paths: {', '.join(robots_alerts[:5])}")
    except requests.RequestException:
        pass

    score = max(0, min(100, score))
    grade = (
        "A+" if score >= 95 else
        "A" if score >= 85 else
        "B" if score >= 75 else
        "C" if score >= 60 else
        "D" if score >= 45 else "F"
    )

    with get_db() as conn:
        conn.execute(
            "INSERT INTO web_scans (target_url, grade, score, tls_version, missing_headers) VALUES (?, ?, ?, ?, ?)",
            (resp.url, grade, score, tls_info["version"], ", ".join(missing_headers) or "None"),
        )

    md_report = (
        f"# PS-SENTINEL Passive Security Posture Report\n"
        f"- **Engine:** PS-SENTINEL // P·S Core\n"
        f"- **Target:** {resp.url}\n"
        f"- **Audit Date (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
        f"- **Posture Grade:** {grade} ({score}/100)\n"
        f"- **TLS Protocol / Cipher:** {tls_info['version']} / {tls_info['cipher']}\n"
        f"- **Certificate Issuer / Expiry:** {tls_info['issuer']} ({tls_info['days_remaining']} days)\n"
        f"- **security.txt:** {'Present' if has_security_txt else 'Not Found'}\n\n"
        f"## Findings\n"
        + ("\n".join(f"- {f}" for f in findings) if findings else "- All passive posture checks passed.")
    )

    return jsonify({
        "target_url": resp.url,
        "status_code": resp.status_code,
        "grade": grade,
        "score": score,
        "tls": tls_info,
        "has_security_txt": has_security_txt,
        "robots_alerts": robots_alerts[:10],
        "present_headers": present_headers,
        "missing_headers": missing_headers,
        "disclosed_headers": disclosed,
        "cookie_issues": cookie_issues,
        "findings": findings,
        "markdown_report": md_report,
    })


# ---------------------------------------------------------------------------
# Module 2: Phishing URL & Email (.eml) Detector
# ---------------------------------------------------------------------------
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".zip", ".mov", ".work", ".loan", ".buzz", ".rest",
}


def score_single_url(raw_url: str, check_urlhaus: bool = True) -> dict:
    norm = normalize_url(raw_url)
    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()

    entropy = round(c_engine.shannon_entropy(norm), 3)
    c_score = c_engine.url_lexical_score(norm)
    typo_dist, typo_brand = c_engine.detect_typosquat(host)
    digits = sum(c.isdigit() for c in norm)
    dots = norm.count(".")
    hyphens = norm.count("-")

    features = np.array([[len(norm), entropy, dots, hyphens, digits, c_score]])
    ml_pred = int(url_ml_model.predict(features)[0])
    ml_raw = float(url_ml_model.decision_function(features)[0])

    signals = []
    risk = int(c_score * 0.6)

    if typo_dist > 0 and typo_brand:
        risk += 35
        signals.append(
            f"C Levenshtein engine flagged typosquatting impersonation of '{typo_brand}' (edit distance: {typo_dist})."
        )
    if ml_pred == -1:
        risk += 20
        signals.append(f"IsolationForest ML model detected structural URL anomaly (score: {ml_raw:.3f}).")
    if entropy > 4.25:
        risk += 12
        signals.append(f"Elevated Shannon entropy ({entropy} bits) indicates obfuscated path/query strings.")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        risk += 18
        signals.append("Domain uses a high-abuse top-level domain (TLD).")
    try:
        ipaddress.ip_address(host)
        risk += 25
        signals.append("Hostname is a raw IP address instead of a registered domain.")
    except ValueError:
        pass
    if "xn--" in host:
        risk += 25
        signals.append("Punycode (IDN homoglyph) detected in domain.")

    urlhaus_listed = False
    if check_urlhaus and host and URLHAUS_AUTH_KEY:
        try:
            uh = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                headers={"Auth-Key": URLHAUS_AUTH_KEY},
                data={"host": host},
                timeout=4,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if uh.status_code == 200 and uh.json().get("query_status") == "ok":
                urlhaus_listed = True
                risk += 40
                signals.append("Host appears in abuse.ch URLhaus active malware/phishing feed.")
        except requests.RequestException:
            pass

    risk = max(0, min(100, risk))
    verdict = "HIGH RISK" if risk >= 65 else "SUSPICIOUS" if risk >= 35 else "LOW RISK"

    return {
        "indicator": norm,
        "risk_score": risk,
        "verdict": verdict,
        "metrics": {
            "shannon_entropy": entropy,
            "c_lexical_score": c_score,
            "ml_anomaly": ml_pred == -1,
            "typosquat_brand": typo_brand or "None",
            "urlhaus_listed": urlhaus_listed,
            "length": len(norm),
        },
        "signals": signals or ["No high-risk lexical, typosquatting, or ML anomalies detected."],
    }


@app.route("/api/scan/phishing", methods=["POST"])
def scan_phishing():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "url")

    if mode == "url":
        raw_url = data.get("target", "").strip()
        if not raw_url:
            return jsonify({"error": "URL is required."}), 400

        res = score_single_url(raw_url, check_urlhaus=True)
        res["mode"] = "url"

        with get_db() as conn:
            conn.execute(
                "INSERT INTO phishing_logs (input_type, indicator, risk_score, verdict, details) VALUES (?, ?, ?, ?, ?)",
                ("URL", res["indicator"][:180], res["risk_score"], res["verdict"], "; ".join(res["signals"])),
            )
        return jsonify(res)

    elif mode == "email":
        raw_eml = data.get("raw_eml", "").strip()
        if not raw_eml:
            return jsonify({"error": "Raw .eml content or headers are required."}), 400

        msg = email.message_from_string(raw_eml, policy=policy.default)
        from_hdr = msg.get("From", "Unknown")
        reply_to = msg.get("Reply-To", "")
        return_path = msg.get("Return-Path", "")
        subject = msg.get("Subject", "(No Subject)")
        auth_results = msg.get("Authentication-Results", "Not present")
        hop_count = len(msg.get_all("Received") or [])

        domain_match = re.search(r"@([A-Za-z0-9.-]+)", from_hdr)
        sender_domain = domain_match.group(1).lower() if domain_match else ""

        risk = 10
        signals = []

        if reply_to and sender_domain and sender_domain not in reply_to.lower():
            risk += 25
            signals.append(f"Reply-To ({reply_to}) diverges from sender domain ({sender_domain}).")
        if return_path and sender_domain and sender_domain not in return_path.lower():
            risk += 20
            signals.append(f"Return-Path ({return_path}) mismatches sender domain ({sender_domain}).")

        auth_low = auth_results.lower()
        if "spf=fail" in auth_low or "spf=softfail" in auth_low:
            risk += 25
            signals.append("Header Authentication-Results reports SPF failure.")
        if "dkim=fail" in auth_low:
            risk += 25
            signals.append("Header Authentication-Results reports DKIM signature failure.")
        if "dmarc=fail" in auth_low:
            risk += 25
            signals.append("Header Authentication-Results reports DMARC failure.")

        dmarc_record, spf_record, mx_records = "Unavailable", "Unavailable", []
        if HAS_DNSPYTHON and sender_domain:
            try:
                ans = dns.resolver.resolve(f"_dmarc.{sender_domain}", "TXT", lifetime=4)
                dmarc_record = "".join(p.decode() for r in ans for p in r.strings)
                if "p=none" in dmarc_record.lower():
                    risk += 10
                    signals.append("Sender domain DMARC policy is permissive (p=none).")
            except Exception:
                dmarc_record = "Missing DMARC DNS record"
                risk += 15
                signals.append(f"No DMARC TXT record published for {sender_domain}.")

            try:
                ans = dns.resolver.resolve(sender_domain, "TXT", lifetime=4)
                txts = ["".join(p.decode() for p in r.strings) for r in ans]
                spfs = [t for t in txts if t.lower().startswith("v=spf1")]
                spf_record = spfs[0] if spfs else "Missing SPF record"
            except Exception:
                spf_record = "Missing SPF record"

            try:
                mx_ans = dns.resolver.resolve(sender_domain, "MX", lifetime=4)
                mx_records = [str(r.exchange).rstrip(".") for r in mx_ans][:5]
            except Exception:
                mx_records = []

        body_chunks = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ("text/plain", "text/html"):
                    try:
                        body_chunks.append(part.get_content())
                    except Exception:
                        pass
        else:
            try:
                body_chunks.append(msg.get_content())
            except Exception:
                pass

        full_body = "\n".join(str(c) for c in body_chunks)
        found_urls = list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>()]+", full_body)))[:6]
        extracted_urls = []
        for u in found_urls:
            u_res = score_single_url(u, check_urlhaus=False)
            extracted_urls.append({
                "url": u_res["indicator"],
                "risk_score": u_res["risk_score"],
                "verdict": u_res["verdict"],
            })
            if u_res["risk_score"] >= 50:
                risk += 18
                signals.append(
                    f"Embedded email link scored {u_res['risk_score']}/100 ({u_res['verdict']}): {u[:70]}"
                )

        combined = f"{subject} {full_body}".lower()
        lures = [
            w
            for w in (
                "urgent",
                "suspended",
                "verify your account",
                "wire transfer",
                "password expires",
                "click immediately",
                "kyc update",
            )
            if w in combined
        ]
        if lures:
            risk += min(25, len(lures) * 8)
            signals.append(f"Social-engineering urgency triggers: {', '.join(lures)}")

        risk = max(0, min(100, risk))
        verdict = "HIGH RISK" if risk >= 65 else "SUSPICIOUS" if risk >= 35 else "LOW RISK"

        with get_db() as conn:
            conn.execute(
                "INSERT INTO phishing_logs (input_type, indicator, risk_score, verdict, details) VALUES (?, ?, ?, ?, ?)",
                (
                    "EML",
                    f"{sender_domain or from_hdr} | {subject[:75]}",
                    risk,
                    verdict,
                    "; ".join(signals) or "Consistent authentication",
                ),
            )

        return jsonify({
            "mode": "email",
            "indicator": from_hdr,
            "subject": subject,
            "risk_score": risk,
            "verdict": verdict,
            "hop_count": hop_count,
            "dns_auth": {
                "sender_domain": sender_domain or "Unknown",
                "dmarc_record": dmarc_record,
                "spf_record": spf_record,
                "mx_records": mx_records,
                "header_auth": auth_results,
            },
            "extracted_urls": extracted_urls,
            "signals": signals or ["Sender alignment, headers, and embedded links appear clean."],
        })

    return jsonify({"error": "Invalid phishing scan mode."}), 400


# ---------------------------------------------------------------------------
# Module 3: Concurrent OSINT Threat Intelligence Dashboard (with TTL Cache)
# ---------------------------------------------------------------------------
def fetch_rdap(domain: str) -> dict:
    info = {"registrar": "N/A", "created": "N/A", "age_days": None, "status": []}
    try:
        r = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=6,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if r.status_code == 200:
            data = r.json()
            info["status"] = data.get("status", [])[:5]
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration":
                    c_str = ev.get("eventDate", "")
                    info["created"] = c_str[:10]
                    try:
                        dt = datetime.fromisoformat(c_str.replace("Z", "+00:00"))
                        info["age_days"] = (datetime.now(timezone.utc) - dt).days
                    except ValueError:
                        pass
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    vc = ent.get("vcardArray", [])
                    if len(vc) > 1:
                        for item in vc[1]:
                            if item[0] == "fn":
                                info["registrar"] = item[3]
    except requests.RequestException:
        pass
    return info


def fetch_crtsh(domain: str) -> list:
    try:
        r = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=8,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if r.status_code == 200:
            subs = set()
            for entry in r.json()[:200]:
                for name in entry.get("name_value", "").splitlines():
                    clean = name.strip().lower().lstrip("*.")
                    if clean.endswith(domain) and clean != domain:
                        subs.add(clean)
            return sorted(subs)[:30]
    except Exception:
        pass
    return []


def fetch_shodan_internetdb(ip_addr: str) -> dict:
    data = {"ports": [], "vulns": [], "hostnames": [], "tags": []}
    if not ip_addr:
        return data
    try:
        r = requests.get(
            f"https://internetdb.shodan.io/{ip_addr}",
            timeout=6,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if r.status_code == 200:
            j = r.json()
            data = {
                "ports": j.get("ports", []),
                "vulns": j.get("vulns", []),
                "hostnames": j.get("hostnames", []),
                "tags": j.get("tags", []),
            }
    except requests.RequestException:
        pass
    return data


def fetch_dns_records(domain: str) -> dict:
    records = {"A": [], "NS": [], "MX": [], "TXT_count": 0}
    if not HAS_DNSPYTHON:
        return records
    for rtype in ("A", "NS", "MX"):
        try:
            ans = dns.resolver.resolve(domain, rtype, lifetime=4)
            records[rtype] = [str(r).rstrip(".") for r in ans][:6]
        except Exception:
            pass
    try:
        ans = dns.resolver.resolve(domain, "TXT", lifetime=4)
        records["TXT_count"] = len(ans)
    except Exception:
        pass
    return records


def fetch_optional_threat_feeds(target: str, resolved_ip: str, is_ip: bool) -> dict:
    feeds = {}
    if OTX_API_KEY:
        try:
            section = "IPv4" if is_ip else "domain"
            r = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/{section}/{target}/general",
                headers={"X-OTX-API-KEY": OTX_API_KEY},
                timeout=6,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if r.status_code == 200:
                feeds["otx_pulse_count"] = r.json().get("pulse_info", {}).get("count", 0)
        except requests.RequestException:
            pass

    if ABUSEIPDB_API_KEY and resolved_ip:
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": resolved_ip, "maxAgeInDays": 90},
                timeout=6,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if r.status_code == 200:
                d = r.json().get("data", {})
                feeds["abuseipdb_score"] = d.get("abuseConfidenceScore", 0)
                feeds["abuseipdb_isp"] = d.get("isp", "Unknown")
        except requests.RequestException:
            pass
    return feeds


@app.route("/api/osint/lookup", methods=["POST"])
def osint_lookup():
    data = request.get_json(silent=True) or {}
    raw_target = data.get("target", "").strip()
    force_refresh = bool(data.get("force_refresh", False))
    if not raw_target:
        return jsonify({"error": "Domain or IP address is required."}), 400

    if "://" in raw_target:
        raw_target = urlparse(raw_target).hostname or raw_target
    target = raw_target.split("/")[0].strip().lower()

    if not force_refresh:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        with get_db() as conn:
            row = conn.execute(
                "SELECT summary_json FROM osint_cache WHERE query_target = ? AND created_at >= ? ORDER BY id DESC LIMIT 1",
                (target, cutoff),
            ).fetchone()
            if row:
                cached_data = json.loads(row["summary_json"])
                cached_data["cached"] = True
                return jsonify(cached_data)

    is_ip = False
    resolved_ip = None
    try:
        ip_obj = ipaddress.ip_address(target)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return jsonify({"error": "OSINT lookup requires a public IP or domain."}), 403
        is_ip = True
        resolved_ip = target
    except ValueError:
        safe, err = check_ssrf_safe(target)
        if not safe:
            return jsonify({"error": err}), 403
        try:
            resolved_ip = socket.gethostbyname(target)
        except socket.gaierror:
            resolved_ip = None

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_rdap = pool.submit(fetch_rdap, target) if not is_ip else None
        f_crt = pool.submit(fetch_crtsh, target) if not is_ip else None
        f_dns = pool.submit(fetch_dns_records, target) if not is_ip else None
        f_shodan = pool.submit(fetch_shodan_internetdb, resolved_ip)
        f_feeds = pool.submit(fetch_optional_threat_feeds, target, resolved_ip, is_ip)

        rdap_info = f_rdap.result() if f_rdap else {"registrar": "N/A", "created": "N/A", "age_days": None, "status": []}
        subdomains = f_crt.result() if f_crt else []
        dns_records = f_dns.result() if f_dns else {"A": [target], "NS": [], "MX": [], "TXT_count": 0}
        shodan_data = f_shodan.result()
        threat_feeds = f_feeds.result()

    exposure_score = 10
    exposure_score += min(28, len(shodan_data["ports"]) * 5)
    exposure_score += min(45, len(shodan_data["vulns"]) * 15)
    if rdap_info["age_days"] is not None and rdap_info["age_days"] < 30:
        exposure_score += 22
    if threat_feeds.get("otx_pulse_count", 0) > 0:
        exposure_score += 20
    if threat_feeds.get("abuseipdb_score", 0) > 25:
        exposure_score += 25
    exposure_score = min(100, exposure_score)

    payload = {
        "cached": False,
        "target": target,
        "target_type": "IP Address" if is_ip else "Domain",
        "resolved_ip": resolved_ip or "Unresolved",
        "exposure_score": exposure_score,
        "rdap": rdap_info,
        "dns_records": dns_records,
        "subdomains": subdomains,
        "infrastructure": shodan_data,
        "threat_feeds": threat_feeds,
    }

    with get_db() as conn:
        conn.execute(
            "INSERT INTO osint_cache (query_target, target_type, exposure_score, summary_json) VALUES (?, ?, ?, ?)",
            (target, payload["target_type"], exposure_score, json.dumps(payload)),
        )

    return jsonify(payload)


# ---------------------------------------------------------------------------
# Module 4: Breach & Password Security Checker (HIBP k-Anonymity)
# ---------------------------------------------------------------------------
@app.route("/api/audit/password", methods=["POST"])
def audit_password():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not password:
        return jsonify({"error": "Password input is required."}), 400

    entropy_bits, pattern_penalty = c_engine.password_metrics(password)
    length = len(password)
    crack_time = format_crack_time(entropy_bits)

    sha1_hex = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hex[:5], sha1_hex[5:]

    pwned_count = 0
    hibp_status = "Verified via HIBP k-Anonymity Range API (Add-Padding enabled)"
    try:
        r = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "PS-SENTINEL-Audit/2.1", "Add-Padding": "true"},
            timeout=6,
            verify=CA_BUNDLE if CA_BUNDLE else True,
        )
        if r.status_code == 200:
            for line in r.text.splitlines():
                parts = line.split(":")
                if len(parts) == 2 and parts[0].strip() == suffix:
                    pwned_count = int(parts[1].strip())
                    break
        else:
            hibp_status = f"HIBP API returned HTTP {r.status_code}"
    except requests.RequestException:
        hibp_status = "Offline mode: local C entropy evaluated (HIBP unreachable)"

    if pwned_count > 0:
        strength_label = "COMPROMISED"
    elif entropy_bits >= 80 and length >= 14:
        strength_label = "STRONG"
    elif entropy_bits >= 55 and length >= 10:
        strength_label = "MODERATE"
    else:
        strength_label = "WEAK"

    recommendations = []
    if pwned_count > 0:
        recommendations.append(f"Rotate immediately: exposed {pwned_count:,} times in known data breaches.")
    if pattern_penalty > 0:
        recommendations.append(
            f"Predictable patterns detected (-{pattern_penalty} bit penalty for repeats, sequences, or keyboard walks)."
        )
    if length < 14:
        recommendations.append(
            "Extend length to 14–18 characters (NIST SP 800-63B prioritizes length over forced symbol rules)."
        )
    if not recommendations:
        recommendations.append("High adjusted entropy, zero predictable patterns, and zero public breach matches.")

    with get_db() as conn:
        conn.execute(
            "INSERT INTO password_audits (strength_label, entropy_bits, pwned_count) VALUES (?, ?, ?)",
            (strength_label, entropy_bits, pwned_count),
        )

    return jsonify({
        "strength_label": strength_label,
        "entropy_bits": entropy_bits,
        "pattern_penalty": pattern_penalty,
        "length": length,
        "crack_time_est": crack_time,
        "pwned_count": pwned_count,
        "k_anonymity_prefix": prefix,
        "hibp_status": hibp_status,
        "recommendations": recommendations,
    })


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=int(os.getenv("PORT", "5001")))