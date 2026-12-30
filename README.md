<div align="center">

# 🛡️ phishguard

### Paste a suspicious link. Know if it's trying to rob you.

**An offline phishing-URL checker that scores links 0–100 and explains
every warning sign in plain English.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white)
![Licence](https://img.shields.io/badge/Licence-MIT-green?style=flat-square)
![Offline](https://img.shields.io/badge/Privacy-100%25%20offline-orange?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-12%20passing-brightgreen?style=flat-square)

</div>

---

## Why I built this

Phishing links are the number one way accounts get stolen. A message
arrives — *"Your account will be suspended, verify now"* — and the link
leads to a page that looks exactly like Instagram, your bank, or a
delivery company. One login later, the account is gone.

I built **phishguard** to check those links *before* clicking. It runs
completely offline: no network calls, no tracking, the URL never leaves
your machine.

## What it catches

| Warning sign | Example |
|---|---|
| Brand name on the wrong domain | `paypal-secure-login.example.xyz` |
| Lookalike / homograph domains | `paypa1.com`, `g00gle.com`, `rnicrosoft.com`, Cyrillic `pаypal.com` |
| Raw IP address as host | `http://192.168.1.50/login` |
| URL shorteners hiding the destination | `bit.ly/3abcXYZ` |
| Punycode lookalike domains | `xn--pple-43d.com` (decoded and shown to you) |
| Suspicious top-level domains | `.xyz`, `.top`, `.click`, `.zip` |
| `@` tricks that hide the real site | `google.com@evil-site.com` |
| Excessive subdomains & hyphens | `secure-login-verify.account.example.com` |
| Missing HTTPS, odd ports, urgency words | `http://…:8080/verify-otp-kyc` |

### Homograph detection

Attackers register domains that *look* like a real brand: swapping a
letter for a digit (`paypa1`), using letter pairs your eye glosses over
(`rnicrosoft`), or using characters from another alphabet that render
identically (Cyrillic `а` in `pаypal.com`). phishguard folds those
lookalikes back to the letters they imitate, decodes punycode so you can
see what a domain really says, and flags domains that mix writing
systems.

```bash
python3 phishguard.py https://paypa1.com/login
```

```
URL:     https://paypa1.com/login
Score:   30/100
Verdict: SUSPICIOUS — proceed with caution
Why:
  +30  Domain 'paypa1.com' imitates 'paypal' using lookalike characters
```

## Quick start

```bash
git clone https://github.com/mugeesgotmug/phishguard.git
cd phishguard
python3 phishguard.py https://paypal-secure-login.example.xyz/verify
```

```
URL:     https://paypal-secure-login.example.xyz/verify
Score:   40/100
Verdict: SUSPICIOUS — proceed with caution
Why:
  +15  Top-level domain .xyz is frequently abused for phishing
  +25  Mentions 'paypal' but the domain is example.xyz
```

A clean link scores **0/100** with no warning signs.

## For scripts

```bash
python3 phishguard.py --json https://example.com/login
```

Exit codes make it easy to wire into other tools:

| Exit code | Meaning |
|---|---|
| `0` | Low risk |
| `1` | Suspicious |
| `2` | High risk — likely phishing |

## Tests

```bash
python3 -m pytest tests/
```

## Roadmap

- [ ] Web demo — check a link from the browser
- [x] Homograph (lookalike character) detection
- [ ] Optional online mode: domain age + redirect chain
- [ ] Hindi explanations
- [ ] Browser extension

## A note on safety

phishguard is a heuristic aid, not a guarantee. A clean score does not
prove a link is safe. When in doubt, open the official app or website
directly instead of clicking the link — and never enter an OTP on a
page a message sent you to.

## About me

I'm **Mugees Khan**, a cybersecurity builder from Jaipur, India. This is
part of a series of practical security projects I'm shipping in public.

⭐ If phishguard helps you spot a scam link, a star means a lot.

## Licence

MIT — use it, fork it, improve it.
