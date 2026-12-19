# WebCheck: Web Security Headers and TLS Checker

Defensive tool that grades a site's HTTPS configuration (A-F): certificate, TLS versions,
HSTS, CSP, clickjacking protection, cookie flags. **Only for your own or lab systems**:
the CLI refuses non-loopback/private targets unless `--i-own-this` is given.

## Install
    python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
    pip install -r requirements.txt

## Lab setup
    python lab/make_cert.py --out lab/certs/valid
    python lab/make_cert.py --out lab/certs/expired --days -5
    python lab/lab_server.py --profile bad    --port 8441 &
    python lab/lab_server.py --profile medium --port 8442 &
    python lab/lab_server.py --profile good   --port 8443 &
    python lab/lab_server.py --profile good   --port 8444 --certdir lab/certs/expired &

## Run
    python -m webcheck https://localhost:8441/ --cafile lab/certs/valid/cert.pem
    python -m webcheck https://localhost:8443/ --cafile lab/certs/valid/cert.pem --json out.json --html out.html

> Lab note: lab servers use a fixed cipher list (`SAFE_CIPHERS` in `lab/lab_server.py`) so results do not depend on the
> machine's OpenSSL configuration (Kali ships a more permissive one). Restart the lab servers after updating.

## Extensions
**1. Weak cipher detection.** For servers that accept TLS 1.2, every TLS 1.2 cipher suite known to the local
OpenSSL is offered one at a time (16 parallel probes). NULL, anonymous (ADH/AECDH), export, RC4, DES/3DES, MD5 and
< 112-bit suites are flagged: -5 points on the TLS check and the grade is capped at C.
Lab profile for testing: `python lab/lab_server.py --profile weakciphers --port 8445`.

**2. Batch mode.** Scan many lab hosts from a file (one URL per line, `#` comments allowed):

    python -m webcheck --targets targets.example.txt --cafile lab/certs/valid/cert.pem --csv summary.csv --outdir reports/

Targets that fail the scope check or cannot be reached are reported as ERROR; the rest are still scanned.
Exit code 0 = all scanned, 1 = at least one target failed, 2 = bad arguments or unreadable file.

**3. Comparison with nmap** (`sudo apt install nmap`; lab targets only, same scope check):

    python tools/compare_nmap.py https://localhost:8441/ https://localhost:8445/ --cafile lab/certs/valid/cert.pem --csv comparison.csv

Compares accepted TLS versions, number of TLS 1.2 cipher suites and the weak-cipher verdict with `nmap --script ssl-enum-ciphers`.

## Tests
    python -m pytest -q tests

## Test cases (report section 5.9)
    python tests/run_cases.py     # runs 37 documented cases on local lab servers, writes test_cases.csv

## Scoring (100 points)
TLS versions and cipher suites 20, certificate 20, HSTS 15, CSP 20, clickjacking 10, cookies 10, other headers 5.
A >= 90, B >= 80, C >= 70, D >= 60, else F.
Grade caps (as in SSL Labs): an expired certificate or no modern TLS caps the grade at F; an untrusted certificate, accepted TLS 1.0/1.1 or weak cipher suites cap it at C.

## Known limits
Legacy TLS 1.0/1.1 detection depends on the local OpenSSL build; use nginx/testssl.sh to confirm.
Cookies and headers are read from one request (the given URL), no crawling.
