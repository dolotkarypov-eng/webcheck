"""Local test HTTPS server with bad / medium / good security profiles.
Binds to 127.0.0.1 only."""
import argparse, ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
}
SAFE_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:@SECLEVEL=2"

PROFILES = {
    "bad": {"headers": {}, "cookies": ["sid=abc123"], "min_tls": ssl.TLSVersion.TLSv1_2},
    "medium": {"headers": {"Strict-Transport-Security": "max-age=3600",
                           "X-Frame-Options": "SAMEORIGIN",
                           "X-Content-Type-Options": "nosniff",
                           "Content-Security-Policy": "default-src 'self' 'unsafe-inline'"},
               "cookies": ["sid=abc123; Secure; HttpOnly"], "min_tls": ssl.TLSVersion.TLSv1_2},
    "good": {"headers": GOOD_HEADERS,
             "cookies": ["sid=abc123; Secure; HttpOnly; SameSite=Lax"],
             "min_tls": ssl.TLSVersion.TLSv1_3},
    # good headers but deliberately accepts NULL/anonymous/export-grade suites (lab only)
    "weakciphers": {"headers": GOOD_HEADERS,
                    "cookies": ["sid=abc123; Secure; HttpOnly; SameSite=Lax"],
                    "min_tls": ssl.TLSVersion.TLSv1_2,
                    "ciphers": "ALL:COMPLEMENTOFALL:@SECLEVEL=0"},
}


def make_handler(profile):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            for k, v in profile["headers"].items():
                self.send_header(k, v)
            for c in profile["cookies"]:
                self.send_header("Set-Cookie", c)
            self.end_headers()
            self.wfile.write(b"lab server\n")

        def log_message(self, *args):
            pass
    return H


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=PROFILES, required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--certdir", default="lab/certs/valid")
    a = ap.parse_args()
    p = PROFILES[a.profile]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = p["min_tls"]
    # Fixed cipher list so every machine behaves the same (Kali's OpenSSL config is more permissive
    # than the Python default); only the 'weakciphers' profile overrides it on purpose.
    ctx.set_ciphers(p.get("ciphers", SAFE_CIPHERS))
    ctx.load_cert_chain(f"{a.certdir}/cert.pem", f"{a.certdir}/key.pem")
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(p))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"{a.profile} profile on https://localhost:{a.port}/")
    srv.serve_forever()
