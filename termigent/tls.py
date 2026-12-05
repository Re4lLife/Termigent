"""Automatic TLS so nobody has to set up HTTPS by hand.

Order of preference when Termigent is reachable from the network:

1. A publicly trusted Let's Encrypt certificate for the server's public IP
   address (6-day "shortlived" profile, http-01 challenge on port 80). The
   private key is generated on this machine, the certificate is renewed
   automatically, and every client already trusts it: nothing to configure.
2. Fallback: an ephemeral self-signed certificate (fresh key, kept on disk).
   It encrypts traffic but clients must be told to trust it.

Minimal RFC 8555 (ACME) client built on ``cryptography`` and the stdlib.
"""

import asyncio
import base64
import datetime as dt
import errno
import hashlib
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID

LE_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
PROFILE = "shortlived"
CHECK_EVERY = 3600
YELLOW = "\033[33m"
GREEN = "\033[32m"
RESET = "\033[0m"


class AcmeError(Exception):
    pass


def tls_dir() -> Path:
    base = os.environ.get("TERMIGENT_HOME") or str(Path.home() / ".termigent")
    d = Path(base) / "tls"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _san(value: str):
    return x509.IPAddress(ipaddress.ip_address(value)) if is_ip(value) else x509.DNSName(value)


def detect_public_ip() -> str | None:
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=6) as r:
                value = r.read().decode().strip()
            ipaddress.ip_address(value)
            return value
        except Exception:
            continue
    return None


def bind_hint(port: int, err: OSError, platform: str | None = None) -> str:
    """OS-specific advice for a failed bind of the ACME challenge port."""
    platform = platform or sys.platform
    denied = err.errno in (errno.EACCES, errno.EPERM)
    if platform.startswith("win"):
        return (
            f"Another program is using port {port} or has reserved it. "
            f"Find it with: netstat -ano -p tcp | findstr LISTENING "
            f"(look for :{port}; the last number is the process ID)"
        )
    if platform == "darwin":
        if denied:
            return "Permission denied: try running as root."
        return (
            f"Another program is using port {port}. "
            f"Find it with: sudo lsof -nP -iTCP:{port} -sTCP:LISTEN"
        )
    if denied:
        return (
            "Run as root, or allow unprivileged ports from 80: "
            "sudo sysctl -w net.ipv4.ip_unprivileged_port_start=80"
        )
    return f"Another program is using port {port}. Find it with: sudo ss -ltnp 'sport = :{port}'"


# ---- certificate helpers ---------------------------------------------------
def cert_times(cert_pem: bytes) -> tuple[dt.datetime, dt.datetime]:
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.not_valid_before_utc, cert.not_valid_after_utc


def needs_renewal(cert_path: Path) -> bool:
    """True when less than a third of the certificate's lifetime is left."""
    try:
        start, end = cert_times(cert_path.read_bytes())
    except (OSError, ValueError):
        return True
    now = dt.datetime.now(dt.timezone.utc)
    return (end - now) < (end - start) / 3


def cert_fingerprint(cert_path: Path) -> str:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def make_self_signed(names: list[str], cert_path: Path, key_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "termigent")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([_san(n) for n in names]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    _write_private(key_path, _key_pem(key))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


# ---- ACME client -------------------------------------------------------------
class _Challenges(BaseHTTPRequestHandler):
    tokens: dict = {}

    def do_GET(self):
        prefix = "/.well-known/acme-challenge/"
        body = self.tokens.get(self.path[len(prefix):]) if self.path.startswith(prefix) else None
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        if body:
            self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


class AcmeClient:
    def __init__(self, directory: str, ca_file: str | None = None):
        self.directory_url = directory
        ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self._ctx = ctx
        self._nonce = None
        self.dir = self._get(directory)[2]
        self.kid = None
        slug = hashlib.sha256(directory.encode()).hexdigest()[:12]
        self._acct_path = tls_dir() / f"acme-account-{slug}.json"
        self._load_account()

    # transport
    def _open(self, req):
        try:
            with urllib.request.urlopen(req, timeout=30, context=self._ctx) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()
        except (urllib.error.URLError, OSError) as e:
            raise AcmeError(f"cannot reach {req.full_url}: {getattr(e, 'reason', e)}") from e

    def _get(self, url):
        status, headers, body = self._open(urllib.request.Request(url))
        if status != 200:
            raise AcmeError(f"GET {url}: HTTP {status}")
        return status, headers, json.loads(body)

    def _new_nonce(self) -> str:
        req = urllib.request.Request(self.dir["newNonce"], method="HEAD")
        return self._open(req)[1]["Replay-Nonce"]

    # account
    def _load_account(self):
        try:
            data = json.loads(self._acct_path.read_text())
            self.key = serialization.load_pem_private_key(data["key"].encode(), None)
            self.kid = data.get("kid")
        except (OSError, ValueError, KeyError):
            self.key = ec.generate_private_key(ec.SECP256R1())

    def _save_account(self):
        data = {"key": _key_pem(self.key).decode(), "kid": self.kid}
        _write_private(self._acct_path, json.dumps(data).encode())

    @property
    def jwk(self) -> dict:
        n = self.key.public_key().public_numbers()
        return {
            "crv": "P-256",
            "kty": "EC",
            "x": _b64(n.x.to_bytes(32, "big")),
            "y": _b64(n.y.to_bytes(32, "big")),
        }

    @property
    def thumbprint(self) -> str:
        blob = json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()
        return _b64(hashlib.sha256(blob).digest())

    def _post(self, url: str, payload):
        for attempt in range(2):
            protected = {"alg": "ES256", "nonce": self._nonce or self._new_nonce(), "url": url}
            protected.update({"kid": self.kid} if self.kid else {"jwk": self.jwk})
            p64 = _b64(json.dumps(protected).encode())
            d64 = "" if payload is None else _b64(json.dumps(payload).encode())
            der = self.key.sign(f"{p64}.{d64}".encode(), ec.ECDSA(hashes.SHA256()))
            r, s = decode_dss_signature(der)
            jws = {"protected": p64, "payload": d64, "signature": _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}
            req = urllib.request.Request(
                url,
                data=json.dumps(jws).encode(),
                headers={"Content-Type": "application/jose+json"},
                method="POST",
            )
            status, headers, body = self._open(req)
            self._nonce = headers.get("Replay-Nonce")
            if status >= 400:
                try:
                    problem = json.loads(body)
                except ValueError:
                    problem = {"detail": body[:200].decode(errors="replace")}
                if problem.get("type", "").endswith("badNonce") and attempt == 0:
                    self._nonce = None
                    continue
                raise AcmeError(problem.get("detail") or str(problem))
            return status, headers, body

    def _ensure_account(self):
        if self.kid:
            return
        status, headers, _ = self._post(self.dir["newAccount"], {"termsOfServiceAgreed": True})
        self.kid = headers["Location"]
        self._save_account()

    def _json(self, url, payload=None) -> dict:
        return json.loads(self._post(url, payload)[2])

    def _poll(self, url: str, done: tuple, timeout: float = 90) -> dict:
        end = time.monotonic() + timeout
        while True:
            obj = self._json(url, None)
            if obj["status"] in done:
                return obj
            if obj["status"] == "invalid":
                err = obj.get("error") or next(
                    (c.get("error") for c in obj.get("challenges", []) if c.get("error")), {}
                )
                raise AcmeError(f"validation failed: {err.get('detail', obj)}")
            if time.monotonic() > end:
                raise AcmeError(f"timed out waiting on {url}")
            time.sleep(1.5)

    # issuance
    def issue(self, name: str, http_port: int = 80) -> tuple[bytes, bytes]:
        """Return (fullchain_pem, private_key_pem) for an IP address or DNS name."""
        self._ensure_account()
        ident = {"type": "ip" if is_ip(name) else "dns", "value": name}
        order_req = {"identifiers": [ident]}
        if is_ip(name) or PROFILE in self.dir.get("meta", {}).get("profiles", {}):
            order_req["profile"] = PROFILE
        status, headers, body = self._post(self.dir["newOrder"], order_req)
        order, order_url = json.loads(body), headers["Location"]

        handler = type("H", (_Challenges,), {"tokens": {}})
        try:
            httpd = HTTPServer(("0.0.0.0", http_port), handler)
        except OSError as e:
            raise AcmeError(
                f"cannot listen on port {http_port} for the Let's Encrypt challenge "
                f"({e.strerror}). {bind_hint(http_port, e)}"
            ) from e
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            for authz_url in order["authorizations"]:
                authz = self._json(authz_url, None)
                if authz["status"] == "valid":
                    continue
                chal = next(c for c in authz["challenges"] if c["type"] == "http-01")
                handler.tokens[chal["token"]] = f'{chal["token"]}.{self.thumbprint}'
                self._json(chal["url"], {})
                self._poll(authz_url, ("valid",))
        finally:
            httpd.shutdown()
            httpd.server_close()

        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .add_extension(x509.SubjectAlternativeName([_san(name)]), critical=False)
            .sign(key, hashes.SHA256())
        )
        csr_b64 = _b64(csr.public_bytes(serialization.Encoding.DER))
        self._json(order["finalize"], {"csr": csr_b64})
        order = self._poll(order_url, ("valid",))
        _, _, pem = self._post(order["certificate"], None)
        return pem, _key_pem(key)


# ---- orchestration ---------------------------------------------------------------
@dataclass
class TlsSetup:
    kind: str  # "acme" | "self-signed"
    host: str
    certfile: str
    keyfile: str
    ca_file: str | None = None


def _paths():
    d = tls_dir()
    return d / "cert.pem", d / "key.pem", d / "kind"


def obtain_acme(host: str, http_port: int | None = None) -> None:
    directory = os.environ.get("TERMIGENT_ACME_DIRECTORY", LE_DIRECTORY)
    ca_file = os.environ.get("TERMIGENT_ACME_CA") or None
    http_port = http_port or int(os.environ.get("TERMIGENT_ACME_HTTP_PORT", "80"))
    cert_pem, key_pem = AcmeClient(directory, ca_file).issue(host, http_port)
    cert_path, key_path, kind = _paths()
    _write_private(key_path, key_pem)
    cert_path.write_bytes(cert_pem)
    kind.write_text("acme")


def setup(host: str, mode: str) -> TlsSetup:
    """Prepare cert/key files for ``host`` (an IP or DNS name). mode: auto|acme|self-signed."""
    cert_path, key_path, kind_path = _paths()
    current = kind_path.read_text() if kind_path.exists() else ""
    host_file = cert_path.with_name("host")
    same_host = host_file.exists() and host_file.read_text() == host

    if mode in ("auto", "acme"):
        if current == "acme" and same_host and not needs_renewal(cert_path):
            return TlsSetup("acme", host, str(cert_path), str(key_path))
        try:
            print(f"🔒 Requesting a Let's Encrypt certificate for {host} ...", flush=True)
            obtain_acme(host)
            host_file.write_text(host)
            print(f"{GREEN}🔒 Trusted certificate issued for {host} (auto-renews){RESET}", flush=True)
            return TlsSetup("acme", host, str(cert_path), str(key_path))
        except Exception as e:
            if mode == "acme":
                raise AcmeError(str(e)) from e
            print(f"{YELLOW}⚠ Could not get a Let's Encrypt certificate: {e}{RESET}", flush=True)
            print(f"{YELLOW}  Falling back to a self-signed certificate.{RESET}", flush=True)

    if not (current == "self-signed" and same_host and cert_path.exists()):
        make_self_signed([host], cert_path, key_path)
        kind_path.write_text("self-signed")
        host_file.write_text(host)
    return TlsSetup("self-signed", host, str(cert_path), str(key_path), str(cert_path))


async def renew_loop(tls: TlsSetup, ssl_context: ssl.SSLContext) -> None:
    """Renew the ACME certificate in the background and hot-swap it in."""
    cert_path, key_path, _ = _paths()
    while True:
        await asyncio.sleep(CHECK_EVERY)
        if not needs_renewal(cert_path):
            continue
        try:
            await asyncio.to_thread(obtain_acme, tls.host)
            ssl_context.load_cert_chain(str(cert_path), str(key_path))
            print(f"{GREEN}🔒 Certificate renewed{RESET}", flush=True)
        except Exception as e:
            print(f"{YELLOW}⚠ Certificate renewal failed (will retry): {e}{RESET}", flush=True)
