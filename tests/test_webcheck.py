import pytest
from webcheck import grader
from webcheck.cli import ScopeError, validate_target
from webcheck.header_check import csp_problems, hsts_max_age

TLS_OK = {"accepted_versions": {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
          "days_left": 90, "trusted": True, "trust_error": None, "issuer": "CA"}
GOOD = {"headers": {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY", "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer", "permissions-policy": "geolocation=()"},
        "cookies": [{"name": "s", "secure": True, "httponly": True, "samesite": True}]}
EMPTY = {"headers": {}, "cookies": []}


def test_perfect_is_A():
    r = grader.grade(TLS_OK, GOOD)
    assert r["score"] == 100 and r["grade"] == "A"

def test_no_headers_is_fail_grade():
    assert grader.grade(TLS_OK, EMPTY)["grade"] in ("D", "F")

def test_legacy_tls_penalised():
    t = dict(TLS_OK, accepted_versions={**TLS_OK["accepted_versions"], "TLSv1.0": True})
    assert grader.grade(t, GOOD)["score"] < 100

def test_expired_cert_scores_zero():
    t = dict(TLS_OK, days_left=-3)
    f = [x for x in grader.grade_tls(t) if x["name"] == "Certificate"][0]
    assert f["score"] == 0

def test_hsts_short_max_age():
    assert hsts_max_age("max-age=3600") == 3600 and hsts_max_age(None) == 0

def test_csp_unsafe_detected():
    assert csp_problems("script-src 'unsafe-inline'") and not csp_problems("default-src 'self'")

def test_cookie_partial_credit():
    page = {"headers": {}, "cookies": [{"name": "s", "secure": True, "httponly": False, "samesite": False}]}
    f = [x for x in grader.grade_headers(page) if x["name"] == "Cookie flags"][0]
    assert 0 < f["score"] < 10

@pytest.mark.parametrize("url", ["http://localhost/", "ftp://x", "localhost", "https://localhost:99999/"])
def test_bad_urls_rejected(url):
    with pytest.raises((ScopeError, ValueError)):
        validate_target(url)

def test_public_host_rejected():
    with pytest.raises(ScopeError):
        validate_target("https://93.184.216.34/")

def test_loopback_allowed():
    assert validate_target("https://127.0.0.1:8443/") == ("127.0.0.1", 8443)


def test_expired_cert_caps_grade_at_F():
    t = dict(TLS_OK, days_left=-3, expired=True)
    r = grader.grade(t, GOOD)
    assert r["grade"] == "F" and "expired" in r["cap_note"]

def test_legacy_tls_caps_grade_at_C():
    t = dict(TLS_OK, accepted_versions={**TLS_OK["accepted_versions"], "TLSv1.0": True})
    assert grader.grade(t, GOOD)["grade"] in ("C", "D", "F")

def test_untrusted_cert_caps_grade_at_C():
    t = dict(TLS_OK, trusted=False, trust_error="self-signed")
    assert grader.grade(t, GOOD)["grade"] in ("C", "D", "F")

def test_cert_expired_today_is_expired():
    t = dict(TLS_OK, days_left=0, expired=True)  # expired a few hours ago: 0 whole days
    assert grader.grade(t, GOOD)["grade"] == "F"


# ---- extensions: weak ciphers and batch mode ----
from webcheck.cli import read_targets  # noqa: E402
from webcheck.tls_check import is_weak_cipher  # noqa: E402


@pytest.mark.parametrize("name,weak", [
    ("NULL-SHA", True), ("ECDH-anon-NULL", True), ("AECDH-AES128-SHA", True), ("ADH-AES256-SHA", True),
    ("DES-CBC3-SHA", True), ("RC4-SHA", True), ("EXP-RC4-MD5", True), ("NULL-MD5", True),
    ("ECDHE-RSA-AES128-GCM-SHA256", False), ("AES256-SHA", False), ("ECDHE-RSA-CHACHA20-POLY1305", False),
    ("ECDHE-RSA-CAMELLIA256-SHA384", False),
])
def test_weak_cipher_names(name, weak):
    assert is_weak_cipher(name) is weak

def test_low_bit_cipher_is_weak():
    assert is_weak_cipher("SOME-NEW-CIPHER", alg_bits=56)

def test_weak_ciphers_reduce_score_and_cap_grade():
    t = dict(TLS_OK, weak_ciphers=["NULL-SHA"])
    r = grader.grade(t, GOOD)
    assert r["score"] == 95 and r["grade"] == "C" and "weak cipher" in r["cap_note"]

def test_no_weak_ciphers_no_change():
    assert grader.grade(dict(TLS_OK, weak_ciphers=[]), GOOD)["grade"] == "A"

def test_read_targets_skips_comments_and_blanks(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("# lab\nhttps://localhost:1/\n\n   \n  # x\nhttps://localhost:2/\n", encoding="utf-8")
    assert read_targets(str(f)) == ["https://localhost:1/", "https://localhost:2/"]
