#!/usr/bin/env python3
"""PS-SENTINEL CLI Companion — run defensive audits directly from the terminal."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))
import app as sentinel_app  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="PS-SENTINEL Defensive Security CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_web = sub.add_parser("web", help="Run passive web security posture audit")
    p_web.add_argument("url", help="Target URL")

    p_phish = sub.add_parser("phish", help="Analyze URL for phishing indicators")
    p_phish.add_argument("url", help="Suspicious URL")

    p_osint = sub.add_parser("osint", help="Run concurrent OSINT recon on a domain or IP")
    p_osint.add_argument("target", help="Domain or public IP")
    p_osint.add_argument("--force", action="store_true", help="Bypass 1-hour SQLite cache")

    args = parser.parse_args()

    if args.cmd == "web":
        res, _ = sentinel_app.perform_web_scan(args.url)
    elif args.cmd == "phish":
        res = sentinel_app.score_single_url(args.url, check_urlhaus=True)
    elif args.cmd == "osint":
        res, _ = sentinel_app.perform_osint_lookup(args.target, force_refresh=args.force)
    else:
        res = {"error": "Unknown command"}

    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
