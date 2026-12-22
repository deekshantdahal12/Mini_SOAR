"""MiniSOAR: an automated phishing investigation playbook.

Checks the sender IP on AbuseIPDB and each URL on VirusTotal, scores the
combined risk and writes a case report with a recommended action.
"""

import argparse
import base64
import email
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from email import policy

import requests
from dotenv import load_dotenv

ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
VT_URL = "https://www.virustotal.com/api/v3/urls/"
TIMEOUT = 20
VT_FREE_BURST = 4
VT_DELAY = 16

ACTIONS = {
    "HIGH": ("QUARANTINE RECOMMENDED",
             "Remove the email from all inboxes, block the sender, notify affected users "
             "and escalate to Tier 2."),
    "MEDIUM": ("ANALYST REVIEW", "Flag the email, warn the recipient and have an analyst review it."),
    "LOW": ("MONITOR", "No immediate action. Watch for similar messages."),
    "INCONCLUSIVE": ("MANUAL CHECK NEEDED",
                     "Some checks returned no answer, so this case cannot be closed as low risk. "
                     "Check the unanswered items by hand."),
}


class MiniSOAR:
    def __init__(self, vt_key=None, abuse_key=None, session=None, sleep=time.sleep):
        now = datetime.now(timezone.utc)
        self.vt_key = vt_key
        self.abuse_key = abuse_key
        self.session = session or requests.Session()
        self.sleep = sleep
        self.unanswered = 0
        self.case = {
            "id": now.strftime("%Y%m%d%H%M%S"),
            "created": now.isoformat(timespec="seconds"),
            "type": "Phishing investigation",
            "risk_score": 0,
            "risk_level": None,
            "action": None,
            "recommendation": None,
            "findings": [],
        }

    def log(self, severity, indicator, message, points=0):
        """Record a finding and add its points to the case, up to 100."""
        self.case["risk_score"] = min(100, self.case["risk_score"] + points)
        self.case["findings"].append(
            {"severity": severity, "indicator": indicator, "message": message, "points": points})
        print(f"  [{severity:<8}] {indicator}: {message}")

    def no_answer(self, indicator, message):
        self.unanswered += 1
        self.log("UNKNOWN", indicator, message)

    def _get(self, indicator, service, url, **kwargs):
        """Return parsed JSON, or None after recording why there is no answer."""
        try:
            response = self.session.get(url, timeout=TIMEOUT, **kwargs)
        except requests.RequestException as error:
            self.no_answer(indicator, f"{service} request failed ({type(error).__name__})")
            return None
        if response.status_code == 404:
            self.no_answer(indicator, f"never seen by {service}")
            return None
        if response.status_code != 200:
            reason = {401: "key rejected", 429: "quota reached"}.get(
                response.status_code, f"HTTP {response.status_code}")
            self.no_answer(indicator, f"{service} gave no result ({reason})")
            return None
        return response.json()["data"]

    def check_ip(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return self.no_answer(ip, "not a valid IP address")
        if not address.is_global:
            return self.log("INFO", ip, "private or reserved address, skipped")
        if not self.abuse_key:
            return self.no_answer(ip, "ABUSEIPDB_KEY is not set")
        data = self._get(ip, "AbuseIPDB", ABUSE_URL,
                         headers={"Key": self.abuse_key, "Accept": "application/json"},
                         params={"ipAddress": ip, "maxAgeInDays": 90})
        if data is None:
            return None
        score = data["abuseConfidenceScore"]
        text = f"abuse score {score}%, {data['totalReports']} reports, country {data.get('countryCode') or '?'}"
        if score >= 75:
            self.log("CRITICAL", ip, text, 40)
        elif score >= 25:
            self.log("WARNING", ip, text, 20)
        else:
            self.log("OK", ip, text)
        return None

    def check_url(self, url):
        if not self.vt_key:
            return self.no_answer(url, "VT_API_KEY is not set")
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        data = self._get(url, "VirusTotal", VT_URL + url_id, headers={"x-apikey": self.vt_key})
        if data is None:
            return None
        stats = data["attributes"].get("last_analysis_stats") or {}
        total = sum(stats.values())
        if not total:
            return self.no_answer(url, "VirusTotal has no analysis yet")
        malicious = stats.get("malicious", 0)
        text = f"flagged by {malicious} of {total} engines"
        if malicious >= 5:
            self.log("CRITICAL", url, text, 40)
        elif malicious >= 1:
            self.log("WARNING", url, text, 20)
        else:
            self.log("OK", url, text)
        return None

    def run(self, ip=None, urls=()):
        """Run the playbook and return the finished case."""
        print(f"\nCase {self.case['id']}: phishing investigation")
        if ip:
            self.check_ip(ip)
        for index, url in enumerate(urls):
            if index and len(urls) > VT_FREE_BURST:
                self.sleep(VT_DELAY)
            self.check_url(url)

        score = self.case["risk_score"]
        if score >= 60:
            level = "HIGH"
        elif score >= 30:
            level = "MEDIUM"
        elif self.unanswered:
            level = "INCONCLUSIVE"
        else:
            level = "LOW"
        self.case["risk_level"] = level
        self.case["action"], self.case["recommendation"] = ACTIONS[level]
        return self.case


def refang(value):
    value = re.sub(r"^hxxp", "http", value.strip(), flags=re.I)
    return value.replace("[.]", ".").replace("[:]", ":")


def parse_eml(raw):
    """Return the first external sender IP and the unique URLs of a raw email."""
    message = email.message_from_bytes(raw, policy=policy.default)
    sender_ip = None
    for header in message.get_all("Received", []):
        source = re.sub("ipv6:", " ", re.split(r"\sby\s", str(header), maxsplit=1)[0], flags=re.I)
        for token in re.findall(r"[0-9A-Fa-f:.]{3,}", source):
            try:
                if ipaddress.ip_address(token.strip(".")).is_global:
                    sender_ip = token.strip(".")
                    break
            except ValueError:
                continue
        if sender_ip:
            break
    urls = []
    for part in message.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            urls += re.findall(r"https?://[^\s\"'<>\\)\]]+", part.get_content())
    return sender_ip, list(dict.fromkeys(url.rstrip(".,;") for url in urls))


def format_case(case):
    line = "=" * 60
    return "\n".join([
        "", line, f"  CASE REPORT {case['id']}", line,
        f"  Risk score : {case['risk_score']}/100 ({case['risk_level']})",
        f"  Action     : {case['action']}",
        f"  Next step  : {case['recommendation']}", line])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Automated phishing investigation playbook.")
    parser.add_argument("--ip", metavar="ADDRESS", help="sender IP to check on AbuseIPDB")
    parser.add_argument("--urls", metavar="URL", nargs="+", default=[], help="URLs to check on VirusTotal")
    parser.add_argument("--eml", metavar="FILE", help="read the sender IP and URLs from a saved email")
    parser.add_argument("--output", metavar="FILE", help="save the case as JSON")
    args = parser.parse_args(argv)

    ip, urls = args.ip, [refang(url) for url in args.urls]
    if args.eml:
        try:
            with open(args.eml, "rb") as handle:
                found_ip, found_urls = parse_eml(handle.read())
        except OSError as error:
            parser.error(f"cannot read {args.eml}: {error.strerror}")
        ip = ip or found_ip
        urls = list(dict.fromkeys(urls + found_urls))
    if not ip and not urls:
        if args.eml:
            parser.error("no public sender IP or URL found in that email")
        parser.print_help()
        return 2

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    load_dotenv()
    soar = MiniSOAR(os.getenv("VT_API_KEY"), os.getenv("ABUSEIPDB_KEY"))
    case = soar.run(refang(ip) if ip else None, urls)
    print(format_case(case))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(case, handle, indent=2)
        print(f"  Saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
