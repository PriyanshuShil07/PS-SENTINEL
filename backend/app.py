import base64
import ctypes
import email
from email import policy
import hashlib
import html as html_lib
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
from flask import Flask, Response, jsonify, render_template, request
from sklearn.ensemble import RandomForestClassifier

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

try:
    import weasyprint
    HAS_WEASYPRINT = True
except Exception:
    HAS_WEASYPRINT = False

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "ps_sentinel.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
ENGINE_DIR = BASE_DIR / "engine"

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "frontend" / "templates"),
    static_folder=str(BASE_DIR / "frontend" / "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max file triage upload


def get_api_key(env_name: str, req_keys: dict | None = None) -> str:
    """Resolve optional API key from session request override first, then environment."""
    if req_keys and req_keys.get(env_name):
        return str(req_keys[env_name]).strip()
    return os.getenv(env_name, "").strip()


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

                self.lib.calc_buffer_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                self.lib.calc_buffer_entropy.restype = ctypes.c_double

                self.lib.detect_magic_type.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_int,
                ]
                self.lib.detect_magic_type.restype = None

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
            except (OSError, AttributeError):
                self.active = False

    def shannon_entropy(self, text: str) -> float:
        if self.active:
            return float(self.lib.calc_shannon_entropy(text.encode("utf-8", errors="ignore")))
        return self.buffer_entropy(text.encode("utf-8", errors="ignore"))

    def buffer_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        if self.active:
            return float(self.lib.calc_buffer_entropy(data, len(data)))
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in freq if c > 0)

    def magic_type(self, data: bytes) -> str:
        if self.active:
            buf = ctypes.create_string_buffer(64)
            self.lib.detect_magic_type(data, len(data), buf, 64)
            return buf.value.decode("utf-8", errors="ignore")
        if data.startswith(b"%PDF"):
            return "PDF"
        if data.startswith(b"PK\x03\x04"):
            return "ZIP/Office"
        if data.startswith(b"MZ"):
            return "PE/EXE"
        if data.startswith(b"\x7fELF"):
            return "ELF"
        if data.startswith(b"\x89PNG"):
            return "PNG"
        if data.startswith(b"\xff\xd8\xff"):
            return "JPEG"
        if data.startswith(b"#!"):
            return "Script"
        return "Unknown / Plain Text"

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
# Supervised RandomForest URL Phishing Classifier + Feature Explainability
# ---------------------------------------------------------------------------
ML_FEATURE_NAMES = [
    "URL Length",
    "Shannon Entropy",
    "Subdomain/Dot Depth",
    "Hyphen Density",
    "Digit Count",
    "C Lexical Score",
    "Brand Typosquat Flag",
    "High-Abuse TLD Flag",
    "Raw IP / Punycode Flag",
]


def build_phishing_rf_model() -> RandomForestClassifier:
    rng = np.random.default_rng(2026)
    n_benign = 400
    n_phish = 400

    X_benign = np.column_stack([
        rng.normal(32, 10, n_benign).clip(12, 72),
        rng.normal(3.6, 0.30, n_benign).clip(2.4, 4.3),
        rng.poisson(2, n_benign).clip(1, 4),
        rng.poisson(0.7, n_benign).clip(0, 3),
        rng.poisson(1.0, n_benign).clip(0, 5),
        rng.normal(5, 4, n_benign).clip(0, 18),
        np.zeros(n_benign),
        rng.binomial(1, 0.03, n_benign),
        np.zeros(n_benign),
    ])

    X_phish = np.column_stack([
        rng.normal(86, 26, n_phish).clip(32, 180),
        rng.normal(4.45, 0.35, n_phish).clip(3.7, 5.5),
        rng.poisson(5, n_phish).clip(2, 10),
        rng.poisson(4, n_phish).clip(1, 10),
        rng.poisson(9, n_phish).clip(1, 30),
        rng.normal(52, 18, n_phish).clip(18, 100),
        rng.binomial(1, 0.45, n_phish),
        rng.binomial(1, 0.55, n_phish),
        rng.binomial(1, 0.25, n_phish),
    ])

    X = np.vstack([X_benign, X_phish])
    y = np.concatenate([np.zeros(n_benign), np.ones(n_phish)])

    clf = RandomForestClassifier(n_estimators=120, max_depth=8, random_state=2026)
    clf.fit(X, y)
    return clf


phish_rf_model = build_phishing_rf_model()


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
    if CA_BUNDLE:
        return ssl.create_default_context(cafile=CA_BUNDLE)
    return ssl.create_default_context()


def format_crack_time(entropy_bits: float) -> str:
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
# Core Analysis Functions (Reusable by Flask Routes, Sweep & CLI)
# ---------------------------------------------------------------------------
def perform_web_scan(raw_url: str) -> tuple[dict, int]:
    target_url = normalize_url(raw_url)
    parsed = urlparse(target_url)
    hostname = parsed.hostname
    if not hostname:
        return {"error": "Invalid URL format."}, 400

    safe, err = check_ssrf_safe(hostname)
    if not safe:
        return {"error": err}, 403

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
            headers={"User-Agent": "PS-SENTINEL-PassiveAuditor/2.2"},
        )
    except requests.RequestException as exc:
        return {"error": f"Connection failed: {exc}"}, 502

    redirect_chain = [f"{r.status_code} -> {r.url}" for r in resp.history] + [f"{resp.status_code} (Final) {resp.url}"]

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

    # CAA DNS Record Check
    caa_records = []
    if HAS_DNSPYTHON and final_parsed.hostname:
        try:
            ans = dns.resolver.resolve(final_parsed.hostname, "CAA", lifetime=4)
            caa_records = [str(r) for r in ans][:5]
        except Exception:
            caa_records = []
    if not caa_records:
        findings.append("No DNS CAA record found (any CA may issue certificates for this host).")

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

    # Historical Scan Drift (compare with previous scan of same URL)
    drift = None
    with get_db() as conn:
        prev = conn.execute(
            "SELECT grade, score, tls_version, missing_headers, created_at FROM web_scans "
            "WHERE target_url = ? ORDER BY id DESC LIMIT 1",
            (resp.url,),
        ).fetchone()
        if prev:
            prev_missing = set(h.strip() for h in (prev["missing_headers"] or "").split(",") if h.strip() and h.strip() != "None")
            curr_missing = set(missing_headers)
            drift = {
                "previous_grade": prev["grade"],
                "previous_score": prev["score"],
                "score_delta": score - prev["score"],
                "previous_date": prev["created_at"],
                "newly_missing_headers": sorted(curr_missing - prev_missing),
                "fixed_headers": sorted(prev_missing - curr_missing),
            }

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
        f"- **CAA DNS Records:** {', '.join(caa_records) if caa_records else 'None'}\n"
        f"- **security.txt:** {'Present' if has_security_txt else 'Not Found'}\n\n"
        f"## Findings\n"
        + ("\n".join(f"- {f}" for f in findings) if findings else "- All passive posture checks passed.")
    )

    return {
        "target_url": resp.url,
        "status_code": resp.status_code,
        "grade": grade,
        "score": score,
        "tls": tls_info,
        "caa_records": caa_records,
        "redirect_chain": redirect_chain,
        "has_security_txt": has_security_txt,
        "robots_alerts": robots_alerts[:10],
        "present_headers": present_headers,
        "missing_headers": missing_headers,
        "disclosed_headers": disclosed,
        "cookie_issues": cookie_issues,
        "findings": findings,
        "drift": drift,
        "markdown_report": md_report,
    }, 200


SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".click", ".zip", ".mov", ".work", ".loan", ".buzz", ".rest",
}


def score_single_url(raw_url: str, check_urlhaus: bool = True, req_keys: dict | None = None) -> dict:
    norm = normalize_url(raw_url)
    parsed = urlparse(norm)
    host = (parsed.hostname or "").lower()

    entropy = round(c_engine.shannon_entropy(norm), 3)
    c_score = c_engine.url_lexical_score(norm)
    typo_dist, typo_brand = c_engine.detect_typosquat(host)
    digits = sum(c.isdigit() for c in norm)
    dots = norm.count(".")
    hyphens = norm.count("-")
    bad_tld = int(any(host.endswith(tld) for tld in SUSPICIOUS_TLDS))

    is_raw_ip = 0
    try:
        ipaddress.ip_address(host)
        is_raw_ip = 1
    except ValueError:
        pass
    is_punycode = int("xn--" in host)

    feature_vec = np.array([[
        len(norm), entropy, dots, hyphens, digits, c_score,
        int(typo_dist > 0), bad_tld, int(is_raw_ip or is_punycode),
    ]])
    ml_prob = float(phish_rf_model.predict_proba(feature_vec)[0][1])
    ml_risk = int(round(ml_prob * 100))

    # Feature Explainability: rank top active risk factors weighted by RF importance
    importances = phish_rf_model.feature_importances_
    raw_vals = feature_vec[0]
    norm_scales = [120.0, 5.0, 6.0, 6.0, 15.0, 100.0, 1.0, 1.0, 1.0]
    contributions = []
    for name, val, scale, imp in zip(ML_FEATURE_NAMES, raw_vals, norm_scales, importances):
        impact = round(min(1.0, float(val) / scale) * float(imp) * 100, 1)
        contributions.append({"feature": name, "value": round(float(val), 2), "impact": impact})
    top_factors = sorted(contributions, key=lambda x: x["impact"], reverse=True)[:4]

    signals = []
    risk = int(round(0.55 * ml_risk + 0.45 * c_score))

    if typo_dist > 0 and typo_brand:
        risk = max(risk, 70)
        signals.append(
            f"C Levenshtein engine flagged typosquatting impersonation of '{typo_brand}' (edit distance: {typo_dist})."
        )
    if ml_risk >= 60:
        signals.append(f"RandomForest classifier estimated {ml_risk}% phishing probability.")
    if entropy > 4.25:
        signals.append(f"Elevated Shannon entropy ({entropy} bits) suggests obfuscated path/query strings.")
    if bad_tld:
        risk = max(risk, risk + 12)
        signals.append("Domain uses a high-abuse top-level domain (TLD).")
    if is_raw_ip:
        risk = max(risk, 75)
        signals.append("Hostname is a raw IP address instead of a registered domain.")
    if is_punycode:
        risk = max(risk, 75)
        signals.append("Punycode (IDN homoglyph) detected in domain.")

    urlhaus_listed = False
    urlhaus_key = get_api_key("URLHAUS_AUTH_KEY", req_keys)
    if check_urlhaus and host and urlhaus_key:
        try:
            uh = requests.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                headers={"Auth-Key": urlhaus_key},
                data={"host": host},
                timeout=4,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if uh.status_code == 200 and uh.json().get("query_status") == "ok":
                urlhaus_listed = True
                risk = min(100, risk + 35)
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
            "ml_probability": ml_risk,
            "typosquat_brand": typo_brand or "None",
            "urlhaus_listed": urlhaus_listed,
            "length": len(norm),
        },
        "top_factors": top_factors,
        "signals": signals or ["No high-risk lexical, typosquatting, or ML phishing indicators detected."],
    }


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


def fetch_optional_threat_feeds(target: str, resolved_ip: str, is_ip: bool, req_keys: dict | None = None) -> dict:
    feeds = {}
    otx_key = get_api_key("OTX_API_KEY", req_keys)
    abuse_key = get_api_key("ABUSEIPDB_API_KEY", req_keys)

    if otx_key:
        try:
            section = "IPv4" if is_ip else "domain"
            r = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/{section}/{target}/general",
                headers={"X-OTX-API-KEY": otx_key},
                timeout=6,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if r.status_code == 200:
                feeds["otx_pulse_count"] = r.json().get("pulse_info", {}).get("count", 0)
        except requests.RequestException:
            pass

    if abuse_key and resolved_ip:
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": abuse_key, "Accept": "application/json"},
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


def perform_osint_lookup(raw_target: str, force_refresh: bool = False, req_keys: dict | None = None) -> tuple[dict, int]:
    if "://" in raw_target:
        raw_target = urlparse(raw_target).hostname or raw_target
    target = raw_target.split("/")[0].strip().lower()
    if not target:
        return {"error": "Domain or IP address is required."}, 400

    # Previous record for drift comparison + 1-hour TTL cache check
    prev_payload = None
    with get_db() as conn:
        last_row = conn.execute(
            "SELECT summary_json, created_at FROM osint_cache WHERE query_target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        if last_row:
            prev_payload = json.loads(last_row["summary_json"])
            if not force_refresh:
                cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
                if last_row["created_at"] >= cutoff:
                    prev_payload["cached"] = True
                    return prev_payload, 200

    is_ip = False
    resolved_ip = None
    try:
        ip_obj = ipaddress.ip_address(target)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return {"error": "OSINT lookup requires a public IP or domain."}, 403
        is_ip = True
        resolved_ip = target
    except ValueError:
        safe, err = check_ssrf_safe(target)
        if not safe:
            return {"error": err}, 403
        try:
            resolved_ip = socket.gethostbyname(target)
        except socket.gaierror:
            resolved_ip = None

    with ThreadPoolExecutor(max_workers=5) as pool:
        f_rdap = pool.submit(fetch_rdap, target) if not is_ip else None
        f_crt = pool.submit(fetch_crtsh, target) if not is_ip else None
        f_dns = pool.submit(fetch_dns_records, target) if not is_ip else None
        f_shodan = pool.submit(fetch_shodan_internetdb, resolved_ip)
        f_feeds = pool.submit(fetch_optional_threat_feeds, target, resolved_ip, is_ip, req_keys)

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

    # Historical Drift
    drift = None
    if prev_payload:
        prev_ports = set(prev_payload.get("infrastructure", {}).get("ports", []))
        curr_ports = set(shodan_data["ports"])
        prev_vulns = set(prev_payload.get("infrastructure", {}).get("vulns", []))
        curr_vulns = set(shodan_data["vulns"])
        drift = {
            "exposure_delta": exposure_score - prev_payload.get("exposure_score", exposure_score),
            "new_ports": sorted(curr_ports - prev_ports),
            "closed_ports": sorted(prev_ports - curr_ports),
            "new_vulns": sorted(curr_vulns - prev_vulns),
        }

    # Build Attack-Surface Graph nodes & edges for Canvas visualization
    nodes = [{"id": "root", "label": target, "type": "target"}]
    edges = []
    if resolved_ip:
        nodes.append({"id": "ip", "label": resolved_ip, "type": "ip"})
        edges.append(["root", "ip"])
    if rdap_info["registrar"] != "N/A":
        nodes.append({"id": "reg", "label": rdap_info["registrar"][:22], "type": "registrar"})
        edges.append(["root", "reg"])
    for p in shodan_data["ports"][:8]:
        pid = f"port_{p}"
        nodes.append({"id": pid, "label": f"Port {p}", "type": "port"})
        edges.append(["ip" if resolved_ip else "root", pid])
    for v in shodan_data["vulns"][:6]:
        vid = f"cve_{v}"
        nodes.append({"id": vid, "label": v, "type": "cve"})
        edges.append(["ip" if resolved_ip else "root", vid])
    for s in subdomains[:8]:
        sid = f"sub_{s}"
        nodes.append({"id": sid, "label": s[:24], "type": "subdomain"})
        edges.append(["root", sid])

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
        "drift": drift,
        "graph": {"nodes": nodes, "edges": edges},
    }

    with get_db() as conn:
        conn.execute(
            "INSERT INTO osint_cache (query_target, target_type, exposure_score, summary_json) VALUES (?, ?, ?, ?)",
            (target, payload["target_type"], exposure_score, json.dumps(payload)),
        )

    return payload, 200


# ---------------------------------------------------------------------------
# Routes: Frontend, Overview, Full Sweep & Health Drawer
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", c_engine_active=c_engine.active, has_weasyprint=HAS_WEASYPRINT)


@app.route("/api/overview", methods=["GET"])
def api_overview():
    with get_db() as conn:
        web_rows = [dict(r) for r in conn.execute("SELECT * FROM web_scans ORDER BY id DESC LIMIT 6")]
        phish_rows = [dict(r) for r in conn.execute("SELECT * FROM phishing_logs ORDER BY id DESC LIMIT 6")]
        osint_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, query_target, target_type, exposure_score, created_at "
                "FROM osint_cache ORDER BY id DESC LIMIT 6"
            )
        ]
        file_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, filename, magic_type, risk_score, verdict, created_at "
                "FROM file_triages ORDER BY id DESC LIMIT 6"
            )
        ]

        web_count = conn.execute("SELECT COUNT(*) FROM web_scans").fetchone()[0]
        web_avg = conn.execute("SELECT AVG(score) FROM web_scans").fetchone()[0]
        phish_count = conn.execute("SELECT COUNT(*) FROM phishing_logs").fetchone()[0]
        phish_high = conn.execute("SELECT COUNT(*) FROM phishing_logs WHERE verdict = 'HIGH RISK'").fetchone()[0]
        osint_count = conn.execute("SELECT COUNT(*) FROM osint_cache").fetchone()[0]
        pwd_count = conn.execute("SELECT COUNT(*) FROM password_audits").fetchone()[0]
        pwd_pwned = conn.execute("SELECT COUNT(*) FROM password_audits WHERE pwned_count > 0").fetchone()[0]
        file_count = conn.execute("SELECT COUNT(*) FROM file_triages").fetchone()[0]
        jwt_count = conn.execute("SELECT COUNT(*) FROM jwt_audits").fetchone()[0]

    return jsonify({
        "c_engine_active": c_engine.active,
        "has_weasyprint": HAS_WEASYPRINT,
        "stats": {
            "total_scans": web_count + phish_count + osint_count + pwd_count + file_count + jwt_count,
            "web_count": web_count,
            "web_avg_score": round(web_avg, 1) if web_avg is not None else None,
            "phish_count": phish_count,
            "high_risk_phish": phish_high,
            "osint_count": osint_count,
            "pwd_count": pwd_count,
            "compromised_pwds": pwd_pwned,
            "file_count": file_count,
            "jwt_count": jwt_count,
        },
        "recent_web": web_rows,
        "recent_phish": phish_rows,
        "recent_osint": osint_rows,
        "recent_files": file_rows,
    })


@app.route("/api/history", methods=["DELETE"])
def clear_history():
    with get_db() as conn:
        for tbl in ("web_scans", "phishing_logs", "osint_cache", "password_audits", "file_triages", "jwt_audits"):
            conn.execute(f"DELETE FROM {tbl}")
    return jsonify({"status": "cleared"})


@app.route("/api/sweep", methods=["POST"])
def full_target_sweep():
    """Unified Full Target Sweep: runs Web Posture + Phishing URL + OSINT concurrently."""
    data = request.get_json(silent=True) or {}
    raw_target = data.get("target", "").strip()
    req_keys = data.get("api_keys") or {}
    if not raw_target:
        return jsonify({"error": "Target domain or URL is required."}), 400

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_web = pool.submit(perform_web_scan, raw_target)
        f_phish = pool.submit(score_single_url, raw_target, True, req_keys)
        f_osint = pool.submit(perform_osint_lookup, raw_target, False, req_keys)

        web_res, web_status = f_web.result()
        phish_res = f_phish.result()
        osint_res, osint_status = f_osint.result()

    if web_status == 403 or osint_status == 403:
        return jsonify({"error": web_res.get("error") or osint_res.get("error")}), 403

    web_score = web_res.get("score", 50) if web_status == 200 else 40
    phish_safety = 100 - phish_res.get("risk_score", 50)
    osint_safety = 100 - (osint_res.get("exposure_score", 50) if osint_status == 200 else 50)
    trust_score = int(round(0.40 * web_score + 0.35 * phish_safety + 0.25 * osint_safety))

    trust_label = "TRUSTED" if trust_score >= 78 else "CAUTION" if trust_score >= 50 else "HIGH RISK"
    return jsonify({
        "target": raw_target,
        "trust_score": trust_score,
        "trust_label": trust_label,
        "web": web_res if web_status == 200 else {"error": web_res.get("error")},
        "phishing": phish_res,
        "osint": osint_res if osint_status == 200 else {"error": osint_res.get("error")},
    })


@app.route("/api/health", methods=["POST"])
def api_health():
    """Check live connectivity of external intelligence feeds & configured API keys."""
    data = request.get_json(silent=True) or {}
    req_keys = data.get("api_keys") or {}

    endpoints = {
        "HIBP Range API": "https://api.pwnedpasswords.com/range/21BD1",
        "Shodan InternetDB": "https://internetdb.shodan.io/1.1.1.1",
        "RDAP Registry": "https://rdap.org/domain/example.com",
        "crt.sh CT Logs": "https://crt.sh/",
    }

    def ping_url(name: str, url: str):
        try:
            r = requests.get(url, timeout=4, verify=CA_BUNDLE if CA_BUNDLE else True)
            return name, {"online": r.status_code < 500, "status": r.status_code}
        except requests.RequestException:
            return name, {"online": False, "status": "unreachable"}

    feeds = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        for name, result in pool.map(lambda kv: ping_url(kv[0], kv[1]), endpoints.items()):
            feeds[name] = result

    keys_status = {
        k: bool(get_api_key(k, req_keys))
        for k in ("OTX_API_KEY", "ABUSEIPDB_API_KEY", "URLHAUS_AUTH_KEY", "VT_API_KEY", "MALWAREBAZAAR_KEY")
    }
    return jsonify({
        "c_engine_active": c_engine.active,
        "weasyprint_pdf": HAS_WEASYPRINT,
        "feeds": feeds,
        "keys_configured": keys_status,
    })


# ---------------------------------------------------------------------------
# Module 1 Routes: Web Posture + Executive PDF Export
# ---------------------------------------------------------------------------
@app.route("/api/scan/web", methods=["POST"])
def scan_web_posture():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "").strip()
    if not raw_url:
        return jsonify({"error": "Target URL is required."}), 400
    payload, status = perform_web_scan(raw_url)
    return jsonify(payload), status


@app.route("/api/report/pdf", methods=["POST"])
def export_pdf_report():
    """Generate a styled Executive PDF via WeasyPrint (or print-ready HTML fallback)."""
    d = request.get_json(silent=True) or {}
    target = html_lib.escape(str(d.get("target_url", "Unknown Target")))
    grade = html_lib.escape(str(d.get("grade", "N/A")))
    score = html_lib.escape(str(d.get("score", "0")))
    tls = d.get("tls") or {}
    findings = d.get("findings") or []
    caa = d.get("caa_records") or []

    findings_html = "".join(f"<li>{html_lib.escape(str(f))}</li>" for f in findings) or "<li>No passive misconfigurations detected.</li>"
    report_html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; color: #0f172a; margin: 36px; }}
.header {{ background: #07101f; color: #00f5d4; padding: 20px 24px; border-radius: 8px; }}
.header h1 {{ margin: 0; font-size: 20px; letter-spacing: 2px; }}
.header p {{ margin: 4px 0 0; color: #94a3b8; font-size: 12px; }}
.grid {{ display: flex; gap: 14px; margin: 20px 0; }}
.box {{ flex: 1; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; background: #f8fafc; }}
.label {{ font-size: 10px; text-transform: uppercase; color: #64748b; }}
.val {{ font-size: 18px; font-weight: 700; margin-top: 4px; color: #0f172a; }}
h2 {{ font-size: 15px; border-bottom: 2px solid #0ea5e9; padding-bottom: 4px; margin-top: 22px; }}
ul {{ padding-left: 20px; line-height: 1.6; font-size: 13px; }}
.footer {{ margin-top: 32px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; }}
</style></head><body>
<div class="header">
  <h1>PS-SENTINEL // EXECUTIVE SECURITY POSTURE REPORT</h1>
  <p>P·S Core Audit Engine &bull; Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>
</div>
<p style="margin-top:16px;"><strong>Target Endpoint:</strong> {target}</p>
<div class="grid">
  <div class="box"><div class="label">Posture Grade</div><div class="val">{grade} ({score}/100)</div></div>
  <div class="box"><div class="label">TLS Protocol</div><div class="val">{html_lib.escape(str(tls.get('version', 'N/A')))}</div></div>
  <div class="box"><div class="label">Cert Expiry</div><div class="val">{html_lib.escape(str(tls.get('days_remaining', 'N/A')))} days</div></div>
  <div class="box"><div class="label">CAA Records</div><div class="val">{len(caa)}</div></div>
</div>
<h2>Passive Security Findings &amp; Remediation</h2>
<ul>{findings_html}</ul>
<div class="footer">PS-SENTINEL // Passive Defensive Security Report (Non-Intrusive Audit)</div>
</body></html>"""

    if HAS_WEASYPRINT:
        pdf_bytes = weasyprint.HTML(string=report_html).write_pdf()
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={"Content-Disposition": "attachment; filename=ps-sentinel-executive-report.pdf"},
        )

    return Response(
        report_html,
        mimetype="text/html",
        headers={"Content-Disposition": "attachment; filename=ps-sentinel-executive-report.html"},
    )


# ---------------------------------------------------------------------------
# Module 2 Routes: Phishing URL, EML (+ MTA-STS) & Bulk Batch Scanner
# ---------------------------------------------------------------------------
@app.route("/api/scan/phishing", methods=["POST"])
def scan_phishing():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "url")
    req_keys = data.get("api_keys") or {}

    if mode == "url":
        raw_url = data.get("target", "").strip()
        if not raw_url:
            return jsonify({"error": "URL is required."}), 400

        res = score_single_url(raw_url, check_urlhaus=True, req_keys=req_keys)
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

        dmarc_record, spf_record, mta_sts_record, mx_records = "Unavailable", "Unavailable", "Not Found", []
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
                ans = dns.resolver.resolve(f"_mta-sts.{sender_domain}", "TXT", lifetime=4)
                mta_sts_record = "".join(p.decode() for r in ans for p in r.strings)
            except Exception:
                mta_sts_record = "Not Configured"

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
            w for w in ("urgent", "suspended", "verify your account", "wire transfer", "password expires", "click immediately", "kyc update")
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
                ("EML", f"{sender_domain or from_hdr} | {subject[:75]}", risk, verdict, "; ".join(signals) or "Consistent authentication"),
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
                "mta_sts_record": mta_sts_record,
                "mx_records": mx_records,
                "header_auth": auth_results,
            },
            "extracted_urls": extracted_urls,
            "signals": signals or ["Sender alignment, headers, and embedded links appear clean."],
        })

    return jsonify({"error": "Invalid phishing scan mode."}), 400


@app.route("/api/scan/batch", methods=["POST"])
def scan_batch_urls():
    """Scan up to 50 URLs concurrently for SOC bulk triage."""
    data = request.get_json(silent=True) or {}
    raw_list = data.get("urls", [])
    req_keys = data.get("api_keys") or {}
    if isinstance(raw_list, str):
        raw_list = [line.strip() for line in raw_list.splitlines() if line.strip()]

    urls = list(dict.fromkeys(u.strip() for u in raw_list if u.strip()))[:50]
    if not urls:
        return jsonify({"error": "Provide at least one URL."}), 400

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda u: score_single_url(u, check_urlhaus=False, req_keys=req_keys), urls))

    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return jsonify({
        "count": len(results),
        "high_risk": sum(1 for r in results if r["verdict"] == "HIGH RISK"),
        "suspicious": sum(1 for r in results if r["verdict"] == "SUSPICIOUS"),
        "low_risk": sum(1 for r in results if r["verdict"] == "LOW RISK"),
        "results": results,
    })


# ---------------------------------------------------------------------------
# Module 3 Route: OSINT Lookup
# ---------------------------------------------------------------------------
@app.route("/api/osint/lookup", methods=["POST"])
def osint_lookup():
    data = request.get_json(silent=True) or {}
    raw_target = data.get("target", "").strip()
    force_refresh = bool(data.get("force_refresh", False))
    req_keys = data.get("api_keys") or {}
    if not raw_target:
        return jsonify({"error": "Domain or IP address is required."}), 400
    payload, status = perform_osint_lookup(raw_target, force_refresh=force_refresh, req_keys=req_keys)
    return jsonify(payload), status


# ---------------------------------------------------------------------------
# Module 4 Route: Breach & Password Security Checker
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
            headers={"User-Agent": "PS-SENTINEL-Audit/2.2", "Add-Padding": "true"},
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


# ---------------------------------------------------------------------------
# Module 5 Route: Static File & Malware Hash Triage (Zero Execution)
# ---------------------------------------------------------------------------
EXT_MAGIC_MAP = {
    ".pdf": {"PDF"},
    ".zip": {"ZIP/Office"},
    ".docx": {"ZIP/Office"},
    ".xlsx": {"ZIP/Office"},
    ".pptx": {"ZIP/Office"},
    ".exe": {"PE/EXE"},
    ".dll": {"PE/EXE"},
    ".png": {"PNG"},
    ".jpg": {"JPEG"},
    ".jpeg": {"JPEG"},
    ".gif": {"GIF"},
    ".gz": {"GZIP"},
    ".rar": {"RAR"},
    ".db": {"SQLite"},
    ".sqlite": {"SQLite"},
}


@app.route("/api/triage/file", methods=["POST"])
def triage_file():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded."}), 400
    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename."}), 400

    filename = Path(uploaded.filename).name
    ext = Path(filename).suffix.lower()
    raw_bytes = uploaded.read()
    size_bytes = len(raw_bytes)
    if size_bytes == 0:
        return jsonify({"error": "File is empty."}), 400

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    entropy = round(c_engine.buffer_entropy(raw_bytes), 3)
    magic_type = c_engine.magic_type(raw_bytes[:64])

    risk = 5
    findings = []
    spoofed = False

    # Check extension vs. magic-byte spoofing
    if magic_type in ("PE/EXE", "ELF", "Mach-O") and ext not in (".exe", ".dll", ".elf", ".bin", ".dylib", ".so"):
        spoofed = True
        risk += 55
        findings.append(f"CRITICAL: Executable binary ({magic_type}) masquerading with '{ext or 'no'}' extension!")
    elif ext in EXT_MAGIC_MAP and magic_type not in EXT_MAGIC_MAP[ext]:
        spoofed = True
        risk += 30
        findings.append(f"Extension mismatch: filename claims '{ext}' but binary header is '{magic_type}'.")

    # Double-extension lure check (e.g., invoice.pdf.exe)
    if len(Path(filename).suffixes) >= 2 and ext in (".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1"):
        risk += 35
        findings.append(f"Double-extension execution lure detected: {filename}")

    # Packing / encryption entropy check
    if entropy >= 7.2 and magic_type not in ("ZIP/Office", "PNG", "JPEG", "GZIP", "RAR"):
        risk += 25
        findings.append(f"High byte entropy ({entropy} bits/byte) indicates packed, obfuscated, or encrypted payload.")

    # Extract printable IOCs (URLs & IPv4s) from first 1 MB without executing anything
    sample_text = raw_bytes[: 1024 * 1024].decode("latin-1", errors="ignore")
    iocs_urls = list(dict.fromkeys(re.findall(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]{6,120}", sample_text)))[:12]
    iocs_ips = list(dict.fromkeys(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", sample_text)))[:12]

    # Optional Hash-Only Threat Lookup (MalwareBazaar / VirusTotal — file is NEVER uploaded)
    hash_intel = {"malwarebazaar": "Not checked (no key)", "virustotal": "Not checked (no key)"}
    mb_key = request.form.get("MALWAREBAZAAR_KEY", "").strip() or os.getenv("MALWAREBAZAAR_KEY", "").strip()
    vt_key = request.form.get("VT_API_KEY", "").strip() or os.getenv("VT_API_KEY", "").strip()

    if mb_key:
        try:
            r = requests.post(
                "https://mb-api.abuse.ch/api/v1/",
                headers={"Auth-Key": mb_key},
                data={"query": "get_info", "hash": sha256_hex},
                timeout=5,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if r.status_code == 200:
                qs = r.json().get("query_status")
                if qs == "ok":
                    risk = 100
                    sig = r.json().get("data", [{}])[0].get("signature", "Malware")
                    hash_intel["malwarebazaar"] = f"MATCH ({sig})"
                    findings.append(f"SHA-256 matches known malware sample in MalwareBazaar: {sig}")
                else:
                    hash_intel["malwarebazaar"] = "No match in MalwareBazaar"
        except requests.RequestException:
            hash_intel["malwarebazaar"] = "Lookup failed"

    if vt_key:
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha256_hex}",
                headers={"x-apikey": vt_key},
                timeout=5,
                verify=CA_BUNDLE if CA_BUNDLE else True,
            )
            if r.status_code == 200:
                stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = stats.get("malicious", 0)
                hash_intel["virustotal"] = f"{mal} malicious detections"
                if mal > 0:
                    risk = min(100, risk + 50)
                    findings.append(f"VirusTotal hash intelligence reports {mal} malicious engine detections.")
            elif r.status_code == 404:
                hash_intel["virustotal"] = "Hash not seen in VirusTotal"
        except requests.RequestException:
            hash_intel["virustotal"] = "Lookup failed"

    risk = max(0, min(100, risk))
    verdict = "HIGH RISK" if risk >= 65 else "SUSPICIOUS" if risk >= 30 else "LOW RISK"

    with get_db() as conn:
        conn.execute(
            "INSERT INTO file_triages (filename, sha256, file_size, entropy, magic_type, spoofed, risk_score, verdict) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (filename[:120], sha256_hex, size_bytes, entropy, magic_type, int(spoofed), risk, verdict),
        )

    return jsonify({
        "filename": filename,
        "size_bytes": size_bytes,
        "sha256": sha256_hex,
        "entropy": entropy,
        "magic_type": magic_type,
        "spoofed": spoofed,
        "risk_score": risk,
        "verdict": verdict,
        "hash_intel": hash_intel,
        "iocs": {"urls": iocs_urls, "ips": iocs_ips},
        "findings": findings or ["Static binary headers, entropy, and extension alignment appear clean."],
    })


# ---------------------------------------------------------------------------
# Module 6 Route: JWT & Token Security Auditor (Local Decode, Zero Storage)
# ---------------------------------------------------------------------------
def b64url_decode_json(segment: str) -> dict:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("utf-8"))
    return json.loads(decoded.decode("utf-8"))


@app.route("/api/audit/jwt", methods=["POST"])
def audit_jwt():
    data = request.get_json(silent=True) or {}
    token = data.get("token", "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    parts = token.split(".")
    if len(parts) != 3:
        return jsonify({"error": "Invalid JWT structure. Expected 3 dot-separated Base64URL segments."}), 400

    try:
        header = b64url_decode_json(parts[0])
        payload = b64url_decode_json(parts[1])
    except Exception as exc:
        return jsonify({"error": f"Failed to decode JWT JSON segments: {exc}"}), 400

    alg = str(header.get("alg", "MISSING"))
    risk = 5
    findings = []

    if alg.lower() == "none" or alg == "MISSING":
        risk += 60
        findings.append(f"CRITICAL: JWT header uses insecure algorithm '{alg}' (signature bypass risk).")
    elif alg.upper().startswith("HS"):
        risk += 10
        findings.append(f"Symmetric HMAC algorithm ({alg}) detected—ensure a >=256-bit secret key is enforced server-side.")

    if not parts[2]:
        risk += 55
        findings.append("CRITICAL: JWT signature segment is empty (unsigned token).")

    if "jku" in header or "x5u" in header:
        risk += 25
        findings.append("Header contains 'jku' or 'x5u' remote key URL—verify strict allowlist to prevent SSRF/key spoofing.")

    now_ts = int(datetime.now(timezone.utc).timestamp())
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        risk += 25
        findings.append("Missing 'exp' (expiration) claim—token may remain valid indefinitely.")
    elif isinstance(exp, (int, float)):
        if exp < now_ts:
            risk += 15
            findings.append("Token is expired ('exp' timestamp is in the past).")
        elif isinstance(iat, (int, float)) and (exp - iat) > 86400 * 30:
            risk += 15
            findings.append("Excessive token lifetime (>30 days between 'iat' and 'exp').")

    if "nbf" not in payload:
        findings.append("No 'nbf' (not-before) claim present.")

    # Detect sensitive keys leaked in unencrypted JWT payload
    sensitive_keys = {"password", "passwd", "secret", "ssn", "credit_card", "card_number", "api_key", "private_key"}
    leaked = [k for k in payload.keys() if k.lower() in sensitive_keys]
    if leaked:
        risk += 35
        findings.append(f"Sensitive claims exposed in unencrypted Base64 payload: {', '.join(leaked)}")

    risk = max(0, min(100, risk))
    verdict = "HIGH RISK" if risk >= 60 else "WARNING" if risk >= 25 else "PASS"

    with get_db() as conn:
        conn.execute(
            "INSERT INTO jwt_audits (alg, risk_score, verdict, issues_count) VALUES (?, ?, ?, ?)",
            (alg[:20], risk, verdict, len(findings)),
        )

    return jsonify({
        "alg": alg,
        "risk_score": risk,
        "verdict": verdict,
        "has_signature": bool(parts[2]),
        "header": header,
        "payload": payload,
        "findings": findings or ["JWT structure, algorithm, and standard claims look sound."],
    })


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=int(os.getenv("PORT", "5001")))
