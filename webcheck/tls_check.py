"""TLS module: certificate (issuer, expiry, trust), negotiated version/cipher,
and which protocol versions the server accepts."""
import datetime
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

from cryptography import x509
from cryptography.x509.oid import NameOID

TIMEOUT = 5
VERSIONS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


WEAK_MARKS = ("NULL", "RC4", "DES", "EXP", "MD5", "ADH", "AECDH", "ANON")
CIPHER_WORKERS = 16


def is_weak_cipher(name, alg_bits=None):
    """Weak = no encryption (NULL), no authentication (anonymous DH/ECDH),
    export grade, RC4, DES/3DES, MD5, or fewer than 112 bits of security."""
    up = name.upper()
    return any(m in up for m in WEAK_MARKS) or (alg_bits is not None and alg_bits < 112)


class TLSCheckError(Exception):
    """Raised when the host cannot be reached or does not speak TLS."""


def _unverified_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _name(attrs):
    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        found = attrs.get_attributes_for_oid(oid)
        if found:
            return found[0].value
    return "unknown"


def _parse_cert(der):
    cert = x509.load_der_x509_certificate(der)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:  # older cryptography
        not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "issuer": _name(cert.issuer),
        "subject": _name(cert.subject),
        "self_signed": cert.issuer == cert.subject,
        "expires": not_after.date().isoformat(),
        "expired": not_after < now,
        # int() truncates toward zero, so a cert that expired 5 days ago reports -5
        "days_left": int((not_after - now).total_seconds() / 86400),
    }


def _probe(host, port, tls_version):
    """True if the server completes a handshake using exactly this version."""
    ctx = _unverified_ctx()
    try:
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # let the client try old versions
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def _tls12_candidates():
    """Every cipher suite the local OpenSSL knows that is usable in TLS 1.2."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    seen = {}
    for c in ctx.get_ciphers():
        if c["protocol"] != "TLSv1.3":
            seen.setdefault(c["name"], c["alg_bits"])
    return seen


def _probe_cipher(host, port, name):
    ctx = _unverified_ctx()
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(f"{name}:@SECLEVEL=0")
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def enumerate_ciphers(host, port):
    """Offer each TLS 1.2 cipher suite on its own and record which the server accepts.
    TLS 1.3 suites are all strong, so they are not tested. Lab targets only."""
    cands = _tls12_candidates()
    with ThreadPoolExecutor(max_workers=CIPHER_WORKERS) as ex:
        ok = list(ex.map(lambda n: _probe_cipher(host, port, n), cands))
    accepted = sorted(n for n, good in zip(cands, ok) if good)
    return {"ciphers_tested": len(cands),
            "ciphers_tls12": accepted,
            "weak_ciphers": [n for n in accepted if is_weak_cipher(n, cands[n])]}


def check_tls(host, port=443, cafile=None, probe_ciphers=True):
    result = {"host": host, "port": port}
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with _unverified_ctx().wrap_socket(s, server_hostname=host) as t:
                der = t.getpeercert(binary_form=True)
                result["version"] = t.version()
                result["cipher"] = t.cipher()[0]
    except (ssl.SSLError, OSError) as exc:
        raise TLSCheckError(f"cannot establish TLS with {host}:{port}: {exc}") from exc

    result.update(_parse_cert(der))

    # Is the certificate trusted for this hostname?
    try:
        ctx = ssl.create_default_context(cafile=cafile)
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                result["trusted"], result["trust_error"] = True, None
    except ssl.SSLCertVerificationError as exc:
        result["trusted"], result["trust_error"] = False, exc.verify_message
    except (ssl.SSLError, OSError) as exc:
        result["trusted"], result["trust_error"] = False, str(exc)

    result["accepted_versions"] = {n: _probe(host, port, v) for n, v in VERSIONS.items()}
    if probe_ciphers and result["accepted_versions"]["TLSv1.2"]:
        result.update(enumerate_ciphers(host, port))
    else:
        result.update({"ciphers_tested": 0, "ciphers_tls12": [], "weak_ciphers": []})
    return result
