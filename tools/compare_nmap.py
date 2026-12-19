"""Compare WebCheck's TLS findings with nmap's ssl-enum-ciphers script (report 5.9:
'comparison with an existing tool'). LAB TARGETS ONLY: the same scope check as the
main tool is applied, so non-loopback/private hosts are refused.

    python tools/compare_nmap.py https://localhost:8441/ https://localhost:8445/ \
        --cafile lab/certs/valid/cert.pem --csv comparison.csv
"""
import argparse
import csv
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from webcheck import grader  # noqa: E402
from webcheck.cli import ScopeError, validate_target  # noqa: E402
from webcheck.header_check import fetch  # noqa: E402
from webcheck.tls_check import TLSCheckError, check_tls  # noqa: E402

VERSIONS = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")


def run_nmap(host, port, timeout=180):
    cmd = ["nmap", "-Pn", "-p", str(port), "--script", "ssl-enum-ciphers", "-oX", "-", host]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True).stdout
    return parse_nmap(out)


def parse_nmap(xml_text):
    """Return {version: {"ciphers": [...], "least": "A"}} from nmap XML output.
    nmap grades every cipher (A best, F worst); 'least' is the worst grade found."""
    found = {}
    root = ET.fromstring(xml_text)
    for script in root.iter("script"):
        if script.get("id") != "ssl-enum-ciphers":
            continue
        for ver in script.findall("table"):
            v = ver.get("key")
            if v not in VERSIONS:
                continue
            names, grades = [], []
            for t in ver.findall("table"):
                if t.get("key") == "ciphers":
                    for c in t.findall("table"):
                        for e in c.findall("elem"):
                            if e.get("key") == "name":
                                names.append(e.text)
                            elif e.get("key") == "strength":
                                grades.append(e.text)
            found[v] = {"ciphers": names, "least": max(grades) if grades else "-"}
    return found


def compare(url, cafile):
    host, port = validate_target(url)  # lab/own targets only
    tls = check_tls(host, port, cafile)
    res = grader.grade(tls, fetch(url))
    nm = run_nmap(host, port)
    wc_ver = {v for v, ok in tls["accepted_versions"].items() if ok}
    nm_ver = set(nm)
    wc_c12 = set(tls["ciphers_tls12"])
    nm_c12 = set(nm.get("TLSv1.2", {}).get("ciphers", []))
    least = max((d["least"] for d in nm.values()), default="-")
    return {
        "target": url,
        "webcheck_versions": ",".join(v for v in VERSIONS if v in wc_ver) or "-",
        "nmap_versions": ",".join(v for v in VERSIONS if v in nm_ver) or "-",
        "versions_agree": "yes" if wc_ver == nm_ver else "NO",
        "webcheck_tls12_ciphers": len(wc_c12),
        "nmap_tls12_ciphers": len(nm_c12),
        "webcheck_weak_ciphers": len(tls["weak_ciphers"]),
        "nmap_least_strength": least,
        "weak_verdict_agree": "yes" if (bool(tls["weak_ciphers"]) == (least in ("C", "D", "E", "F"))) else "NO",
        "webcheck_grade": res["grade"],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("urls", nargs="+")
    ap.add_argument("--cafile")
    ap.add_argument("--csv")
    a = ap.parse_args()
    if not shutil.which("nmap"):
        print("error: nmap not found (sudo apt install nmap)", file=sys.stderr)
        return 2
    rows = []
    for u in a.urls:
        try:
            rows.append(compare(u, a.cafile))
        except (ScopeError, TLSCheckError, subprocess.SubprocessError, ET.ParseError) as exc:
            print(f"error: {u}: {exc}", file=sys.stderr)
    for r in rows:
        print("\n".join(f"{k:28} {v}" for k, v in r.items()) + "\n")
    if a.csv and rows:
        with open(a.csv, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    return 0 if rows else 2


if __name__ == "__main__":
    sys.exit(main())
