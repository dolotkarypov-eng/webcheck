"""Runs the 30 documented test cases (report section 5.9) and writes
test_cases.csv. Live cases start local HTTPS servers on 127.0.0.1 (ephemeral
ports) and call the real CLI; no external host is ever contacted.

    python tests/run_cases.py            # from the project root
"""
import contextlib
import csv
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "lab"))

import lab_server  # noqa: E402
from webcheck import grader, report  # noqa: E402
from webcheck.cli import ScopeError, main, validate_target  # noqa: E402

TMP = tempfile.mkdtemp(prefix="webcheck_cases_")
V1_2, V1_3 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3


# ---------- lab helpers ----------
def make_cert(name, days):
    out = os.path.join(TMP, name)
    subprocess.run([sys.executable, os.path.join(ROOT, "lab", "make_cert.py"),
                    "--out", out, "--days", str(days)], check=True, capture_output=True)
    return out


class _Quiet(ThreadingHTTPServer):
    def handle_error(self, request, client_address):  # probes close early: ignore
        pass


def start_tls(headers, cookies, certdir, min_tls=V1_2, max_tls=None, ciphers=None):
    prof = {"headers": headers, "cookies": cookies}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = min_tls
    if max_tls:
        ctx.maximum_version = max_tls
    ctx.set_ciphers(ciphers or lab_server.SAFE_CIPHERS)
    ctx.load_cert_chain(f"{certdir}/cert.pem", f"{certdir}/key.pem")
    srv = _Quiet(("127.0.0.1", 0), lab_server.make_handler(prof))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def start_plain_http():
    srv = _Quiet(("127.0.0.1", 0), lab_server.make_handler({"headers": {}, "cookies": []}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def start_silent():
    """Accepts TCP connections and never answers (tests timeout handling)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)
    held = []

    def loop():
        while True:
            try:
                held.append(s.accept()[0])
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cli(url, cafile=None, extra=()):
    argv = [url] + (["--cafile", cafile] if cafile else []) + list(extra)
    out, err = io.StringIO(), io.StringIO()
    t0 = time.time()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue().strip(), time.time() - t0


def score_grade(out):
    m = re.search(r"Score : ([\d.]+)/100\s+Grade: (\w)", out)
    return (float(m.group(1)), m.group(2)) if m else (None, None)


def line(out, name):
    for ln in out.splitlines():
        if name in ln and ln.startswith("["):
            return ln
    return ""


# ---------- fixtures ----------
GH = lab_server.GOOD_HEADERS
GC = ["sid=abc123; Secure; HttpOnly; SameSite=Lax"]
valid = make_cert("valid", 365)
expired = make_cert("expired", -5)
CA = os.path.join(valid, "cert.pem")

P = {
    "bad": start_tls({}, ["sid=abc123"], valid),
    "medium": start_tls(lab_server.PROFILES["medium"]["headers"],
                        lab_server.PROFILES["medium"]["cookies"], valid),
    "good": start_tls(GH, GC, valid, min_tls=V1_3),
    "expired": start_tls(GH, GC, expired, min_tls=V1_3),
    "tls12": start_tls(GH, GC, valid, max_tls=V1_2),
    "hsts_short": start_tls({**GH, "Strict-Transport-Security": "max-age=3600"}, GC, valid),
    "csp_eval": start_tls({**GH, "Content-Security-Policy": "default-src 'self' 'unsafe-eval'"}, GC, valid),
    "csp_wild": start_tls({**GH, "Content-Security-Policy": "default-src *"}, GC, valid),
    "fa_only": start_tls({k: v for k, v in GH.items() if k != "X-Frame-Options"}, GC, valid),
    "multi_cookie": start_tls(GH, GC + ["b=2"], valid),
    "no_cookie": start_tls(GH, [], valid),
    "xcto_wrong": start_tls({**GH, "X-Content-Type-Options": "sniff"}, GC, valid),
    "weak": start_tls(GH, GC, valid, ciphers="ALL:COMPLEMENTOFALL:@SECLEVEL=0"),
    "http": start_plain_http(),
    "silent": start_silent(),
    "closed": closed_port(),
}
url = lambda k: f"https://localhost:{P[k]}/"  # noqa: E731

TLS_OK = {"accepted_versions": {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
          "days_left": 90, "expired": False, "trusted": True, "trust_error": None, "issuer": "CA"}
GOOD = {"headers": {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY", "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer", "permissions-policy": "geolocation=()"},
        "cookies": [{"name": "s", "secure": True, "httponly": True, "samesite": True}]}

rows = []


def rec(cid, cat, desc, inp, exp, actual, ok):
    rows.append({"ID": cid, "Category": cat, "Description": desc, "Input": inp,
                 "Expected": exp, "Actual": actual,
                 "Result": "SKIP" if ok is None else ("PASS" if ok else "FAIL")})


def live(cid, desc, key, exp, check, cafile=CA, finding=None, extra=()):
    rc, out, err, _ = cli(url(key), cafile, extra)
    sc, g = score_grade(out)
    act = f"rc={rc}, score={sc}, grade={g}"
    if finding:
        act += f"; {line(out, finding).split('] ', 1)[-1].strip()}"
    if "capped" in out:
        act += "; " + re.search(r"grade capped[^\n]*", out).group(0)
    rec(cid, "Live scan", desc, f"{key} lab profile", exp, act, rc == 0 and check(sc, g, out))


# ---------- A. live scans (19 cases) ----------
live("TC01", "Server with no security headers, cookie without flags", "bad",
     "Grade F, score 40.0", lambda s, g, o: (s, g) == (40.0, "F"))
live("TC02", "Weak HSTS, unsafe CSP, partial cookie flags", "medium",
     "Grade C, score 75.7", lambda s, g, o: (s, g) == (75.7, "C"))
live("TC03", "Fully hardened server (TLS 1.3 only, all headers)", "good",
     "Grade A, score 100.0", lambda s, g, o: (s, g) == (100.0, "A"))
live("TC04", "Expired certificate with otherwise perfect headers", "expired",
     "Grade F (capped), note 'certificate expired'",
     lambda s, g, o: g == "F" and "certificate expired" in o and s == 80.0, finding="Certificate")
live("TC05", "Untrusted certificate (CA file not supplied)", "good",
     "Grade capped at C: 'certificate not trusted'",
     lambda s, g, o: g == "C" and "not trusted" in o, cafile=None, finding="Certificate")
live("TC06", "TLS 1.2 only server (no TLS 1.3)", "tls12",
     "TLS finding 15/20, total 95.0, grade A",
     lambda s, g, o: s == 95.0 and g == "A", finding="TLS protocol")
live("TC07", "HSTS max-age=3600 (below 180 days)", "hsts_short",
     "HSTS partial 7/15, total 92.0",
     lambda s, g, o: s == 92.0 and "[PARTIAL] HSTS" in o, finding="HSTS")
live("TC08", "CSP containing 'unsafe-eval'", "csp_eval",
     "CSP partial 10/20", lambda s, g, o: s == 90.0 and "unsafe-eval" in o, finding="Content-Security")
live("TC09", "CSP containing wildcard source *", "csp_wild",
     "CSP partial 10/20", lambda s, g, o: s == 90.0 and "wildcard" in o, finding="Content-Security")
live("TC10", "No X-Frame-Options but CSP frame-ancestors present", "fa_only",
     "Clickjacking pass 10/10, total 100.0",
     lambda s, g, o: s == 100.0 and "[PASS" in line(o, "Clickjacking"), finding="Clickjacking")
live("TC11", "Two cookies: one with all flags, one with none", "multi_cookie",
     "Cookie flags partial 5.0/10, names weak cookie 'b'",
     lambda s, g, o: "weak cookies: b" in o and "5.0/10" in o, finding="Cookie flags")
live("TC12", "No cookies set", "no_cookie",
     "Cookie flags 10/10 (not applicable)",
     lambda s, g, o: s == 100.0 and "not applicable" in o, finding="Cookie flags")
live("TC13", "X-Content-Type-Options has wrong value 'sniff'", "xcto_wrong",
     "Other headers 3/5, x-content-type-options reported missing",
     lambda s, g, o: s == 98.0 and "x-content-type-options" in line(o, "Other headers"), finding="Other headers")

rc, out, err, _ = cli(url("http"), CA)
rec("TC14", "Error handling", "HTTPS request to a plain-HTTP port (no TLS)", "https:// to HTTP-only server",
    "Clean error message, exit code 2, no traceback", f"rc={rc}; {err[:70]}", rc == 2 and "error:" in err)
rc, out, err, _ = cli(url("closed"), CA)
rec("TC15", "Error handling", "Closed port", "https://localhost:<closed port>/",
    "Clean error message, exit code 2", f"rc={rc}; {err[:70]}", rc == 2 and "error:" in err)
rc, out, err, secs = cli(url("silent"), CA)
rec("TC16", "Error handling", "Server accepts TCP but never answers (timeout)", "silent TCP listener",
    "Exit code 2 within 15 s (no hang)", f"rc={rc} after {secs:.1f} s; {err[:50]}", rc == 2 and secs < 15)
rc, out, err, secs = cli(url("good"), CA)
rec("TC17", "Performance", "Scan time for one URL (objective: < 10 s)", "good lab profile",
    "Completes in < 10 s", f"{secs:.2f} s", rc == 0 and secs < 10)

jpath, hpath = os.path.join(TMP, "r.json"), os.path.join(TMP, "r.html")
rc, out, err, _ = cli(url("medium"), CA, ["--json", jpath, "--html", hpath])
try:
    data = json.load(open(jpath, encoding="utf-8"))
    ok = {"target", "time", "score", "grade", "findings"} <= data.keys() and len(data["findings"]) == 7
    act = f"valid JSON, grade={data['grade']}, {len(data['findings'])} findings"
except Exception as exc:  # noqa: BLE001
    ok, act = False, f"JSON error: {exc}"
rec("TC18", "Report export", "JSON export is valid and complete", "--json out.json", "Valid JSON, 7 findings", act, ok)
html_txt = open(hpath, encoding="utf-8").read() if os.path.exists(hpath) else ""
rec("TC19", "Report export", "HTML export contains grade and findings table", "--html out.html",
    "File exists, shows grade C and 7 table rows",
    f"exists={bool(html_txt)}, rows={html_txt.count('<tr><td>')}", "C" in html_txt and html_txt.count("<tr><td>") == 7)

# ---------- B. scope validation (7 cases) ----------
def scope(cid, desc, u, expect_reject, exp):
    try:
        r = validate_target(u)
        act, ok = f"accepted {r}", not expect_reject
    except (ScopeError, ValueError) as exc:
        act, ok = f"rejected: {str(exc)[:60]}", expect_reject
    rec(cid, "Scope / input validation", desc, u, exp, act, ok)


scope("TC20", "Plain http:// URL is refused", "http://localhost/", True, "Rejected")
scope("TC21", "Non-HTTP scheme refused", "ftp://localhost/", True, "Rejected")
scope("TC22", "URL without scheme refused", "localhost", True, "Rejected")
scope("TC23", "Invalid port refused", "https://localhost:99999/", True, "Rejected")
scope("TC24", "Public IP refused without --i-own-this", "https://93.184.216.34/", True,
      "Rejected (ethics rule: lab targets only)")
scope("TC25", "Unresolvable hostname refused", "https://nonexistent.invalid/", True, "Rejected")
scope("TC26", "Loopback address accepted", "https://127.0.0.1:8443/", False, "Accepted as (127.0.0.1, 8443)")

# ---------- C. scoring logic and output safety (4 cases) ----------
r = grader.grade(TLS_OK, GOOD)
rec("TC27", "Scoring logic", "Perfect input scores 100 / A", "synthetic TLS + headers", "100.0 / A",
    f"{r['score']} / {r['grade']}", (r["score"], r["grade"]) == (100, "A"))
r = grader.grade(dict(TLS_OK, days_left=0, expired=True), GOOD)
rec("TC28", "Scoring logic", "Certificate expired a few hours ago (0 whole days)", "days_left=0, expired=True",
    "Grade F", f"{r['grade']}; {r['cap_note']}", r["grade"] == "F")
r = grader.grade(dict(TLS_OK, accepted_versions={**TLS_OK["accepted_versions"], "TLSv1.0": True}), GOOD)
rec("TC29", "Scoring logic", "Server accepts legacy TLS 1.0 (synthetic input)", "TLSv1.0 accepted",
    "Grade capped at C or lower", f"{r['grade']}; {r['cap_note']}", r["grade"] in "CDF")
evil = "<script>alert(1)</script>"
res = grader.grade(dict(TLS_OK, issuer=evil, version="TLSv1.3", cipher=evil, expires="2030-01-01"), GOOD)
hp = os.path.join(TMP, "x.html")
report.to_html("https://localhost/", res, dict(TLS_OK, issuer=evil, version="TLSv1.3", cipher=evil,
                                               expires="2030-01-01"), hp)
txt = open(hp, encoding="utf-8").read()
rec("TC30", "Output safety", "Malicious text in certificate fields is HTML-escaped in the report",
    "issuer = <script>alert(1)</script>", "No raw <script> tag in HTML",
    "raw tag absent" if evil not in txt else "raw tag present", evil not in txt and "&lt;script&gt;" in txt)


# ---------- D. extensions: weak ciphers, batch mode, nmap comparison (7 cases) ----------
import csv as _csv  # noqa: E402

rc, out, err, _ = cli(url("weak"), CA)
sc, g = score_grade(out)
nweak = re.search(r"\((\d+) total\)", out)
rec("TC31", "Extension: cipher check", "Server accepts NULL / anonymous cipher suites (lab 'weakciphers' profile)",
    "weak lab profile", "Grade C (capped: weak cipher suites), score 95.0, weak suites counted",
    f"rc={rc}, score={sc}, grade={g}, weak suites={nweak.group(1) if nweak else 0}",
    rc == 0 and (sc, g) == (95.0, "C") and "weak cipher suites accepted" in out and bool(nweak))
rc, out, err, _ = cli(url("tls12"), CA)
rec("TC32", "Extension: cipher check", "Hardened TLS 1.2 server accepts no weak cipher suites",
    "tls12 lab profile", "No weak-suite warning, grade A",
    f"rc={rc}, grade={score_grade(out)[1]}, weak mentioned={'weak cipher' in out}",
    rc == 0 and "weak cipher" not in out and score_grade(out)[1] == "A")

tf = os.path.join(TMP, "targets.txt")
cs = os.path.join(TMP, "summary.csv")
open(tf, "w").write(f"# lab targets\n{url('good')}\n\n{url('bad')}\n   # indented comment\n{url('closed')}\n")
buf, ebuf = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
    rc = main(["--targets", tf, "--cafile", CA, "--csv", cs, "--outdir", os.path.join(TMP, "batch")])
grid = list(_csv.DictReader(open(cs, encoding="utf-8-sig")))
grades = [r["grade"] for r in grid]
rec("TC33", "Extension: batch mode", "File with 3 targets (good, bad, closed port) plus comments and a blank line",
    "--targets file --csv --outdir", "3 CSV rows: A, F, ERROR; exit code 1; one report pair per scanned host",
    f"rc={rc}; grades={grades}; reports={len(os.listdir(os.path.join(TMP, 'batch')))}",
    rc == 1 and grades == ["A", "F", "ERROR"] and len(os.listdir(os.path.join(TMP, "batch"))) == 4)

open(tf, "w").write("https://93.184.216.34/\n" + url("good") + "\n")
buf, ebuf = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
    rc = main(["--targets", tf, "--cafile", CA, "--csv", cs])
grid = list(_csv.DictReader(open(cs, encoding="utf-8-sig")))
rec("TC34", "Extension: batch mode", "Public IP in the batch file is refused but the next lab target is still scanned",
    "file: public IP + good lab host", "Row 1 ERROR (scope), row 2 grade A, exit code 1",
    f"rc={rc}; grades={[r['grade'] for r in grid]}",
    rc == 1 and [r["grade"] for r in grid] == ["ERROR", "A"] and "not a loopback" in grid[0]["note"])

buf, ebuf = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(ebuf):
    rc = main(["--targets", os.path.join(TMP, "missing.txt")])
rec("TC35", "Extension: batch mode", "Targets file does not exist", "--targets missing.txt",
    "Clean error, exit code 2, no traceback", f"rc={rc}; {ebuf.getvalue().strip()[:60]}",
    rc == 2 and "error:" in ebuf.getvalue())

try:
    with contextlib.redirect_stderr(io.StringIO()):
        main([url("good"), "--targets", tf])
    code = None
except SystemExit as exc:
    code = exc.code
rec("TC36", "Extension: batch mode", "A URL and --targets given together are rejected", "URL + --targets",
    "Argument error, exit code 2", f"SystemExit({code})", code == 2)

sys.path.insert(0, os.path.join(ROOT, "tools"))
try:
    import compare_nmap
    if not __import__("shutil").which("nmap"):
        raise FileNotFoundError("nmap not installed")
    cmp_ = compare_nmap.compare(url("weak"), CA)
    ok = (cmp_["versions_agree"] == "yes" and cmp_["weak_verdict_agree"] == "yes"
          and cmp_["webcheck_tls12_ciphers"] == cmp_["nmap_tls12_ciphers"])
    act = (f"versions {cmp_['webcheck_versions']} vs {cmp_['nmap_versions']}; TLS1.2 suites "
           f"{cmp_['webcheck_tls12_ciphers']} vs {cmp_['nmap_tls12_ciphers']}; weak {cmp_['webcheck_weak_ciphers']} "
           f"vs nmap least strength {cmp_['nmap_least_strength']}")
except FileNotFoundError as exc:
    ok, act = None, f"skipped: {exc}"
except Exception as exc:  # noqa: BLE001
    ok, act = False, f"error: {exc}"
rec("TC37", "Extension: comparison with nmap", "WebCheck vs nmap ssl-enum-ciphers on the weak-cipher lab server",
    "weak lab profile; tools/compare_nmap.py",
    "Same TLS versions, same number of TLS 1.2 suites, both flag weak suites", act, ok)

# ---------- output ----------
out_csv = os.path.join(ROOT, "test_cases.csv")
with open(out_csv, "w", newline="", encoding="utf-8-sig") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
n_pass = sum(r["Result"] == "PASS" for r in rows)
n_skip = sum(r["Result"] == "SKIP" for r in rows)
for r in rows:
    print(f"{r['ID']} {r['Result']}  {r['Actual'][:90]}")
print(f"\n{n_pass}/{len(rows)} passed ({n_skip} skipped) -> {out_csv}")
sys.exit(0 if n_pass + n_skip == len(rows) else 1)
