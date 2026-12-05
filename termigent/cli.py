"""Command-line entry point for Termigent."""

import argparse
import asyncio
import logging
import sys
from pathlib import Path
from urllib.parse import urlparse

import uvicorn

from termigent import __version__, tls
from termigent.server import build_app

GREEN = "\033[32m"
RESET = "\033[0m"

_QUIET_LOGGERS = (
    "uvicorn",
    "uvicorn.error",
    "uvicorn.access",
    "mcp",
    "mcp.server",
    "mcp.server.sse",
    "anyio",
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="termigent",
        description="Universal MCP server exposing a system terminal over SSE.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Interface to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000)",
    )
    parser.add_argument(
        "--public-url",
        default=None,
        help="URL clients use to reach this server. Only needed behind a reverse "
        "proxy, with --tls off, or to use a domain name instead of the public IP",
    )
    parser.add_argument(
        "--tls",
        choices=["auto", "acme", "self-signed", "off"],
        default="auto",
        help="HTTPS when listening beyond loopback (default: auto = free trusted "
        "Let's Encrypt certificate for the public IP/domain, else self-signed; "
        "off = plain HTTP behind your own proxy)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _silence_network_logs() -> None:
    for name in _QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.CRITICAL)


LOOPBACK = ("127.0.0.1", "localhost", "::1")


async def _serve(host: str, port: int, public_url: str | None, tls_mode: str) -> None:
    secure = None
    if host not in LOOPBACK and tls_mode != "off":
        name = urlparse(public_url).hostname if public_url else None
        name = name or await asyncio.to_thread(tls.detect_public_ip)
        if not name:
            raise SystemExit("termigent: could not detect the public IP; pass --public-url")
        secure = await asyncio.to_thread(tls.setup, name, tls_mode)
        public_url = f"https://{name}:{port}"
        print(f"🔒 TLS: {secure.kind}", flush=True)
        if secure.kind == "self-signed":
            print(
                f"   Clients must trust {secure.certfile}\n"
                f"   (SHA-256 {tls.cert_fingerprint(Path(secure.certfile))})\n"
                f"   e.g. NODE_EXTRA_CA_CERTS={secure.certfile} npx mcp-remote {public_url}/mcp",
                flush=True,
            )
    elif host not in LOOPBACK and not public_url.startswith("https://"):
        print(
            "⚠ Plain HTTP beyond loopback: pairing codes and tokens are NOT encrypted.",
            flush=True,
        )
    if secure or host in LOOPBACK or public_url:
        print(f"🔗 MCP endpoint: {public_url or f'http://127.0.0.1:{port}'}/mcp  (legacy SSE: /sse)", flush=True)

    config = uvicorn.Config(
        build_app(host, port, public_url),
        host=host,
        port=port,
        log_config=None,
        access_log=False,
        ssl_certfile=secure.certfile if secure else None,
        ssl_keyfile=secure.keyfile if secure else None,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())

    while not server.started:
        if task.done():
            await task
            return
        await asyncio.sleep(0.05)

    renewer = None
    if secure and secure.kind == "acme" and config.ssl is not None:
        renewer = asyncio.create_task(tls.renew_loop(secure, config.ssl))

    print(f"{GREEN}Ready!{RESET}", flush=True)
    try:
        await task
    finally:
        if renewer:
            renewer.cancel()


def main(argv: list[str] | None = None) -> None:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.host not in LOOPBACK and args.tls == "off" and args.public_url is None:
        parser.error("--tls off needs --public-url (the URL clients use)")

    for stream in (sys.stdout, sys.stderr):
        try:  # never crash on output the terminal's encoding cannot represent
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    _silence_network_logs()

    print(
        f"🚀 Launching Termigent on {args.host}:{args.port}",
        flush=True,
    )
    print("🔐 First connection from a client shows a pairing code here.", flush=True)

    try:
        asyncio.run(_serve(args.host, args.port, args.public_url, args.tls))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
