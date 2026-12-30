import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from phishguard import analyse


def test_clean_url_scores_zero():
    r = analyse("https://www.google.com/search?q=jaipur")
    assert r.score == 0


def test_ip_host_flagged():
    r = analyse("http://192.168.1.50/login/verify/account")
    assert r.score >= 30


def test_brand_impersonation_flagged():
    r = analyse("https://paypal-secure-login.example.xyz/verify")
    assert r.score >= 30
    assert any("paypal" in f.reason for f in r.findings)


def test_shortener_flagged():
    r = analyse("https://bit.ly/3abcXYZ")
    assert any("shortener" in f.reason for f in r.findings)


def test_at_sign_flagged():
    r = analyse("https://google.com@evil-example.com/")
    assert r.score >= 30


def test_real_brand_domain_not_flagged_for_brand():
    r = analyse("https://www.paypal.com/signin")
    assert not any("Mentions" in f.reason for f in r.findings)


def test_leetspeak_brand_lookalike_flagged():
    r = analyse("https://paypa1.com/login")
    assert any("imitates 'paypal'" in f.reason for f in r.findings)


def test_digit_brand_lookalike_flagged():
    r = analyse("https://g00gle.com/accounts")
    assert any("imitates 'google'" in f.reason for f in r.findings)


def test_letter_pair_brand_lookalike_flagged():
    r = analyse("https://rnicrosoft.com/login")
    assert any("imitates 'microsoft'" in f.reason for f in r.findings)


def test_cyrillic_homograph_flagged():
    # The "а" below is Cyrillic, not Latin — the classic homograph trick.
    r = analyse("https://pаypal.com/login")
    assert r.score >= 30
    assert any("imitates 'paypal'" in f.reason for f in r.findings)


def test_punycode_decoded_and_flagged():
    r = analyse("https://xn--pple-43d.com/login")
    assert any("decodes to" in f.reason for f in r.findings)


def test_real_brand_not_flagged_as_lookalike():
    r = analyse("https://www.microsoft.com/en-in")
    assert not any("imitates" in f.reason for f in r.findings)
    assert r.score == 0
