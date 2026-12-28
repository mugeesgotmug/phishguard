# 🛡️ phishguard

A small, **offline** phishing-URL checker. Paste a suspicious link, get a
risk score (0–100) with plain-English reasons — no network calls, so the
URL never leaves your machine.

Built by [Mugees Khan](https://github.com/mugeesgotmug) as part of a series
of practical cybersecurity tools.

## Why

Phishing links are the #1 way accounts get stolen — fake bank, Instagram
and delivery pages that look real. phishguard checks a link for the
classic warning signs before you click:

- Raw IP address instead of a domain
- Brand names (PayPal, SBI, Instagram…) on the *wrong* domain
- URL shorteners hiding the destination
- Punycode lookalike domains
- Suspicious TLDs, excessive subdomains, hyphen-stuffed domains
- `@` tricks, non-standard ports, urgency words in the path
- Missing HTTPS

## Usage

```bash
python3 phishguard.py https://paypal-secure-login.example.xyz/verify
```

```
URL:     https://paypal-secure-login.example.xyz/verify
Score:   40/100
Verdict: SUSPICIOUS — proceed with caution
Why:
  +15  Top-level domain .xyz is frequently abused for phishing
  +25  Mentions 'paypal' but the domain is example.xyz
  ...
```

JSON output for scripts:

```bash
python3 phishguard.py --json https://example.com/login
```

Exit codes: `0` low risk, `1` suspicious, `2` high risk — handy in scripts.

## Tests

```bash
python3 -m pytest tests/
```

## Roadmap

- [ ] Browser-extension / web demo version
- [ ] Homograph (lookalike character) detection
- [ ] Domain-age and redirect-chain checks (opt-in, online mode)
- [ ] Hindi explanations

## Disclaimer

phishguard is a heuristic aid, not a guarantee. A clean score does not
prove a link is safe. When in doubt, open the official app/site directly
instead of clicking the link.

## Licence

MIT
