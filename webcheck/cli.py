"""Command-line interface with scope validation (lab/own targets only)."""
import argparse
import csv
import ipaddress
import os
import re
import socket
import sys
from urllib.parse import urlparse

from . import grader, report
from .header_check import HeaderCheckError, fetch
from .tls_check import TLSCheckError, check_tls


class ScopeError(ValueError):
    pass


def _is_local(addr):
    ip = ipaddress.ip_address(addr)
    return ip.is_loopback or ip.is_private


def validate_target(url, allow_external=False):
    """Return (host, port). Rejects non-https URLs and non-lab hosts."""
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname:
        raise ScopeError("URL must look like https://host[:port]/")
    host, port = p.hostname, p.port or 443
    if not (1 <= port <= 65535):
        raise ScopeError("invalid port")
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)}
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve {host}") from exc
    if not allow_external and not all(_is_local(a) for a in addrs):
        raise ScopeError(
            f"{host} is not a loopback/private address. Only scan systems you own or "
            "are authorised to test; use --i-own-this to override.")
    return host, port


def scan(url, cafile=None, allow_external=False):
    """Validate scope, then run the TLS and header checks. Returns (result, tls)."""
    host, port = validate_target(url, allow_external)
    tls = check_tls(host, port, cafile)
    page = fetch(url)
    return grader.grade(tls, page), tls


def read_targets(path):
    """One URL per line; blank lines and lines starting with # are ignored."""
    with open(path, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


def _safe_name(url):
    p = urlparse(url)
    return re.sub(r"[^A-Za-z0-9_.-]", "_", f"{p.hostname}_{p.port or 443}")


def run_batch(a):
    urls = read_targets(a.targets)
    if not urls:
        print("error: no targets in file", file=sys.stderr)
        return 2
    if a.outdir:
        os.makedirs(a.outdir, exist_ok=True)
    rows, failed = [], 0
    for u in urls:
        try:
            res, tls = scan(u, a.cafile, a.allow_external)
        except (ScopeError, TLSCheckError, HeaderCheckError) as exc:
            failed += 1
            rows.append({"target": u, "grade": "ERROR", "score": "", "note": str(exc)})
            print(f"[ERROR] {u}: {exc}", file=sys.stderr)
            continue
        rows.append({"target": u, "grade": res["grade"], "score": res["score"],
                     "note": res.get("cap_note") or ""})
        print(f"[{res['grade']}] {u}  {res['score']}/100  {res.get('cap_note') or ''}")
        if a.outdir:
            base = os.path.join(a.outdir, _safe_name(u))
            report.to_json(u, res, base + ".json")
            report.to_html(u, res, tls, base + ".html")
    if a.csv:
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=["target", "grade", "score", "note"])
            w.writeheader()
            w.writerows(rows)
    print(f"\nScanned {len(urls) - failed}/{len(urls)} targets.")
    return 0 if not failed else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="webcheck",
                                 description="Grade a site's HTTPS configuration (A-F). Defensive tool: lab/own systems only.")
    ap.add_argument("url", nargs="?", help="e.g. https://localhost:8443/")
    ap.add_argument("--targets", metavar="FILE", help="batch mode: file with one URL per line")
    ap.add_argument("--csv", metavar="FILE", help="batch mode: write a summary CSV")
    ap.add_argument("--outdir", metavar="DIR", help="batch mode: write one JSON and HTML report per target")
    ap.add_argument("--cafile", help="PEM file with a CA to trust (for lab self-signed certs)")
    ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--html", metavar="FILE")
    ap.add_argument("--i-own-this", action="store_true", dest="allow_external",
                    help="confirm you own or are authorised to test a non-local target")
    a = ap.parse_args(argv)

    if bool(a.url) == bool(a.targets):
        ap.error("give either a URL or --targets FILE")
    if a.targets:
        try:
            return run_batch(a)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        res, tls = scan(a.url, a.cafile, a.allow_external)
    except (ScopeError, TLSCheckError, HeaderCheckError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(report.to_console(a.url, res))
    if a.json:
        report.to_json(a.url, res, a.json)
    if a.html:
        report.to_html(a.url, res, tls, a.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
