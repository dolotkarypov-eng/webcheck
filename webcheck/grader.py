"""Scoring: 100 points split across checks, mapped to a letter grade A-F."""
from .header_check import csp_problems, hsts_max_age

HSTS_MIN = 15552000  # 180 days
LEGACY = ("TLSv1.0", "TLSv1.1")


def _f(name, max_pts, score, detail, fix=None):
    status = "pass" if score >= max_pts else ("fail" if score <= 0 else "partial")
    return {"name": name, "max": max_pts, "score": round(score, 1),
            "status": status, "detail": detail, "fix": None if status == "pass" else fix}


def grade_tls(tls):
    out = []
    acc = tls["accepted_versions"]
    legacy = [v for v in LEGACY if acc.get(v)]
    if legacy:
        s, d = 5, f"server accepts legacy {', '.join(legacy)}"
    elif acc.get("TLSv1.3"):
        s, d = 20, "TLS 1.3 supported, no legacy versions"
    elif acc.get("TLSv1.2"):
        s, d = 15, "TLS 1.2 only, no legacy versions"
    else:
        s, d = 0, "no modern TLS version accepted"
    weak = tls.get("weak_ciphers") or []
    if weak:
        s = max(0, s - 5)
        d += f"; weak cipher suites accepted: {', '.join(weak[:3])}{' ...' if len(weak) > 3 else ''} ({len(weak)} total)"
    out.append(_f("TLS protocol versions", 20, s, d,
                  "Disable TLS 1.0/1.1, enable TLS 1.2/1.3 and remove NULL, anonymous, export, RC4 and 3DES "
                  "cipher suites (see Mozilla Server Side TLS)."))

    days = tls["days_left"]
    if tls.get("expired", days < 0):
        s, d = 0, f"certificate expired {-days} days ago" if days < 0 else "certificate has expired"
    elif not tls["trusted"]:
        s, d = 5, f"certificate not trusted: {tls['trust_error']}"
    elif days < 30:
        s, d = 10, f"certificate expires in {days} days"
    else:
        s, d = 20, f"trusted, issued by {tls['issuer']}, {days} days left"
    out.append(_f("Certificate", 20, s, d,
                  "Use a certificate from a trusted CA and renew it before expiry (e.g. automated ACME)."))
    return out


def grade_headers(page):
    h, out = page["headers"], []

    v = h.get("strict-transport-security")
    age = hsts_max_age(v)
    if not v:
        s, d = 0, "header missing"
    elif age >= HSTS_MIN:
        s, d = 15, f"max-age={age}"
    else:
        s, d = 7, f"max-age={age} is below {HSTS_MIN} (180 days)"
    out.append(_f("HSTS", 15, s, d,
                  "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))

    v = h.get("content-security-policy")
    probs = csp_problems(v)
    if not v:
        s, d = 0, "header missing"
    elif probs:
        s, d = 10, "; ".join(probs)
    else:
        s, d = 20, "policy present, no unsafe sources"
    out.append(_f("Content-Security-Policy", 20, s, d,
                  "Add a strict CSP, e.g. default-src 'self'; and avoid 'unsafe-inline'."))

    xfo = h.get("x-frame-options", "").upper()
    fa = "frame-ancestors" in h.get("content-security-policy", "").lower()
    ok = xfo in ("DENY", "SAMEORIGIN") or fa
    out.append(_f("Clickjacking protection", 10, 10 if ok else 0,
                  "X-Frame-Options or frame-ancestors set" if ok else "neither header present",
                  "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'none')."))

    cookies = page["cookies"]
    if not cookies:
        out.append(_f("Cookie flags", 10, 10, "no cookies set (not applicable)"))
    else:
        pts = sum((c["secure"] + c["httponly"] + c["samesite"]) / 3 for c in cookies)
        weak = [c["name"] for c in cookies
                if not (c["secure"] and c["httponly"] and c["samesite"])]
        out.append(_f("Cookie flags", 10, 10 * pts / len(cookies),
                      f"weak cookies: {', '.join(weak)}" if weak else "all cookies have Secure, HttpOnly, SameSite",
                      "Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict)."))

    s = 0
    miss = []
    for hdr, pts in (("x-content-type-options", 2), ("referrer-policy", 2), ("permissions-policy", 1)):
        if hdr in h and (hdr != "x-content-type-options" or h[hdr].lower() == "nosniff"):
            s += pts
        else:
            miss.append(hdr)
    out.append(_f("Other headers", 5, s,
                  f"missing: {', '.join(miss)}" if miss else "all present",
                  "Add X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy."))
    return out


def letter(score):
    for limit, g in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= limit:
            return g
    return "F"


ORDER = "ABCDF"


def _cap(tls):
    """Critical TLS problems limit the letter grade no matter how many points the
    headers earn (same idea as SSL Labs). Returns (worst allowed grade, reason)."""
    acc = tls["accepted_versions"]
    if tls.get("expired", tls["days_left"] < 0):
        return "F", "certificate expired"
    if not (acc.get("TLSv1.2") or acc.get("TLSv1.3")):
        return "F", "no modern TLS version accepted"
    if not tls["trusted"]:
        return "C", "certificate not trusted"
    if any(acc.get(v) for v in LEGACY):
        return "C", "legacy TLS 1.0/1.1 accepted"
    if tls.get("weak_ciphers"):
        return "C", "weak cipher suites accepted"
    return None, None


def grade(tls, page):
    findings = grade_tls(tls) + grade_headers(page)
    total = round(sum(f["score"] for f in findings), 1)
    g, cap, reason = letter(total), *_cap(tls)
    if cap and ORDER.index(g) < ORDER.index(cap):
        g, note = cap, f"grade capped at {cap}: {reason}"
    else:
        note = None
    return {"score": total, "grade": g, "cap_note": note, "findings": findings}
