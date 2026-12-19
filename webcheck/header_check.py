"""Header module: fetches one page and inspects security headers and cookies."""
import re

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# verify=False is deliberate: certificate trust is judged by tls_check, and lab
# servers use self-signed certificates.

TIMEOUT = 5
MAX_BYTES = 1_000_000


class HeaderCheckError(Exception):
    pass


def _cookie_info(raw):
    parts = [p.strip() for p in raw.split(";")]
    flags = {p.lower().split("=")[0] for p in parts[1:]}
    return {
        "name": parts[0].split("=")[0],
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": "samesite" in flags,
    }


def fetch(url):
    try:
        r = requests.get(url, timeout=TIMEOUT, verify=False,
                         allow_redirects=False, stream=True)
        r.close()  # headers are enough; do not download the body
    except requests.RequestException as exc:
        raise HeaderCheckError(f"cannot fetch {url}: {exc}") from exc
    headers = {k.lower(): v for k, v in r.headers.items()}
    try:
        raw_cookies = r.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        raw_cookies = [headers["set-cookie"]] if "set-cookie" in headers else []
    return {
        "status": r.status_code,
        "headers": headers,
        "cookies": [_cookie_info(c) for c in raw_cookies],
    }


def hsts_max_age(value):
    m = re.search(r"max-age=(\d+)", value or "", re.I)
    return int(m.group(1)) if m else 0


def csp_problems(value):
    problems = []
    low = (value or "").lower()
    for bad in ("'unsafe-inline'", "'unsafe-eval'"):
        if bad in low:
            problems.append(f"contains {bad}")
    if re.search(r"(^|[\s;])\*(\s|;|$)", low):
        problems.append("contains a wildcard source (*)")
    return problems
