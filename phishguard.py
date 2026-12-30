#!/usr/bin/env python3
"""phishguard — a small, offline phishing-URL checker.

Analyses a URL for common phishing indicators and returns a risk score
(0-100) with plain-English reasons. No network calls: the URL never
leaves your machine.

Usage:
    python3 phishguard.py https://example.com/login
    python3 phishguard.py --json https://example.com/login
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse, unquote

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "loan", "work", "gq", "tk",
    "ml", "cf", "ga", "buzz", "rest", "quest", "sbs",
}

BRAND_KEYWORDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "facebook",
    "instagram", "netflix", "bank", "sbi", "hdfc", "icici", "paytm",
    "whatsapp", "telegram", "binance", "coinbase",
]

URGENCY_WORDS = [
    "verify", "urgent", "suspended", "locked", "confirm", "secure",
    "update", "login", "signin", "account", "password", "otp",
    "kyc", "refund", "prize", "winner", "free",
]

# Characters attackers swap in to imitate a brand name at a glance.
# Digit/symbol lookalikes ("paypa1", "g00gle") and common letter pairs
# ("rnicrosoft" reads as "microsoft", "vvhatsapp" as "whatsapp").
LEET_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "@": "a", "$": "s", "!": "i", "|": "l",
})
LETTER_PAIRS = [("rn", "m"), ("vv", "w"), ("cl", "d")]

# Non-Latin characters that look identical to Latin letters, e.g. the
# Cyrillic "а" in "pаypal.com". This is the classic homograph attack.
CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "ａ": "a", "ｅ": "e", "ｏ": "o", "ｐ": "p", "ｌ": "l",
}


@dataclass
class Finding:
    points: int
    reason: str


@dataclass
class Report:
    url: str
    score: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "HIGH RISK — likely phishing"
        if self.score >= 30:
            return "SUSPICIOUS — proceed with caution"
        if self.score > 0:
            return "LOW RISK — minor warning signs"
        return "NO WARNING SIGNS FOUND"

    def add(self, points: int, reason: str) -> None:
        self.findings.append(Finding(points, reason))
        self.score = min(100, self.score + points)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [
                {"points": f.points, "reason": f.reason} for f in self.findings
            ],
        }


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _decode_punycode(host: str) -> str:
    """Return the host with any xn-- labels decoded to Unicode."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _normalise_lookalikes(text: str) -> str:
    """Fold lookalike characters back to the letters they imitate."""
    folded = "".join(CONFUSABLES.get(ch, ch) for ch in text.lower())
    folded = folded.translate(LEET_MAP)
    for pair, letter in LETTER_PAIRS:
        folded = folded.replace(pair, letter)
    return folded


def _scripts_in(host: str) -> set[str]:
    """Writing systems used in the host, e.g. {'LATIN', 'CYRILLIC'}."""
    scripts = set()
    for ch in host:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return scripts


def _check_homographs(host: str, registrable: str, report: Report) -> None:
    """Flag domains that imitate a brand with lookalike characters."""
    decoded = _decode_punycode(host)

    if decoded != host:
        report.add(
            25,
            f"Punycode domain decodes to '{decoded}' — "
            "lookalike characters can imitate a well-known brand",
        )

    scripts = _scripts_in(decoded)
    if len(scripts) > 1:
        report.add(
            25,
            "Domain mixes writing systems ("
            + ", ".join(sorted(s.title() for s in scripts))
            + ") — a classic homograph trick",
        )

    # If folding lookalikes back reveals a brand name that is not
    # actually in the domain, someone is dressing up as that brand:
    # paypa1.com, g00gle.com, rnicrosoft.com, pаypal.com …
    folded = _normalise_lookalikes(decoded)
    if folded != decoded:
        for brand in BRAND_KEYWORDS:
            if brand in folded and brand not in registrable:
                report.add(
                    30,
                    f"Domain '{decoded}' imitates '{brand}' "
                    "using lookalike characters",
                )
                break


def analyse(raw_url: str) -> Report:
    url = raw_url.strip()
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    report = Report(url=raw_url)

    if not host:
        report.add(40, "URL has no recognisable host name")
        return report

    if parsed.scheme != "https":
        report.add(15, f"Uses {parsed.scheme or 'no'} scheme instead of HTTPS")

    if _is_ip(host):
        report.add(30, "Host is a raw IP address instead of a domain name")

    if host in SHORTENERS:
        report.add(20, "URL shortener hides the real destination")

    labels = host.split(".")
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    _check_homographs(host, registrable, report)

    if len(labels) >= 5:
        report.add(15, f"Unusually many subdomains ({len(labels) - 2})")

    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        report.add(15, f"Top-level domain .{tld} is frequently abused for phishing")

    if _decode_punycode(host).count("-") >= 3:
        report.add(10, "Domain contains many hyphens, common in fake brand domains")

    if re.search(r"\d{4,}", host):
        report.add(10, "Domain contains a long run of digits")

    # Brand name appears somewhere other than the registrable domain.
    haystack = (host + unquote(parsed.path)).lower()
    for brand in BRAND_KEYWORDS:
        if brand in haystack and brand not in registrable:
            report.add(25, f"Mentions '{brand}' but the domain is {registrable}")
            break

    if "@" in parsed.netloc:
        report.add(30, "URL contains '@' — the real destination is after the @")

    if parsed.port and parsed.port not in (80, 443):
        report.add(10, f"Non-standard port {parsed.port}")

    if len(url) > 100:
        report.add(10, f"Very long URL ({len(url)} characters)")

    path_words = [w for w in URGENCY_WORDS if w in unquote(parsed.path).lower()]
    if len(path_words) >= 3:
        report.add(10, "Path uses urgency/account words: " + ", ".join(path_words[:5]))

    if "%" in host:
        report.add(15, "Encoded characters in the host name")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline phishing-URL checker")
    parser.add_argument("url", help="URL to analyse")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    report = analyse(args.url)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"URL:     {report.url}")
        print(f"Score:   {report.score}/100")
        print(f"Verdict: {report.verdict}")
        if report.findings:
            print("Why:")
            for f in report.findings:
                print(f"  +{f.points:<3} {f.reason}")
        else:
            print("Why:     no common phishing indicators found")
        print("\nNote: phishguard is a heuristic aid, not a guarantee. "
              "When in doubt, go to the site directly instead of clicking.")
    return 2 if report.score >= 60 else 1 if report.score >= 30 else 0


if __name__ == "__main__":
    sys.exit(main())
