"""MCP server definition and the terminal execution tools.

Commands run as background jobs. A tool call waits up to WAIT_SECONDS for the
job; if it is still running, the call returns the output so far plus a job_id
and the model polls with ``command_output``. No single MCP request therefore
lives long enough to hit a client-side timeout, yet a command may run for hours.
"""

import asyncio
import atexit
import codecs
import os
import secrets
import signal
import subprocess
import sys
import time
from urllib.parse import urlparse

import mcp.server.auth.routes as _auth_routes
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from termigent.auth import PairingProvider

GREEN = "\033[32m"
WHITE = "\033[97m"
OUTPUT = "\033[38;5;252m"
RESET = "\033[0m"
PROMPT = f"{GREEN}agent@termigent:~$ {WHITE}"

WAIT_SECONDS = float(os.environ.get("TERMIGENT_WAIT", "45"))  # per tool call
MAX_WAIT = 55.0
PING_SECONDS = 5.0
MAX_RETURN = 200_000  # chars returned per call
KEEP = 4 * MAX_RETURN  # unread chars buffered per job
JOB_TTL = 3600  # finished, unread jobs are dropped after this

_POSIX = os.name == "posix"
_JOBS: dict = {}


def _output_encoding() -> str:
    """Encoding of command output. Windows consoles use an OEM code page, not UTF-8."""
    if os.name == "nt":
        try:
            import ctypes

            return f"cp{ctypes.windll.kernel32.GetConsoleOutputCP() or ctypes.windll.kernel32.GetOEMCP()}"
        except Exception:
            pass
    return "utf-8"


def _decoder():
    try:
        return codecs.getincrementaldecoder(_output_encoding())(errors="replace")
    except LookupError:
        return codecs.getincrementaldecoder("utf-8")(errors="replace")


def _echo(text: str) -> None:
    sys.stdout.write(f"{OUTPUT}{text}{RESET}")
    sys.stdout.flush()


class Job:
    def __init__(self, command: str):
        self.id = secrets.token_hex(3)
        self.command = command
        self.proc = None
        self.out = ""
        self.dropped = 0
        self.rc = None
        self.done = False
        self.started = time.monotonic()
        self.finished_at = 0.0
        self._finished = asyncio.Event()
        self._dec = _decoder()
        self._last = "\n"

    async def start(self) -> None:
        kw = {"start_new_session": True} if _POSIX else {}
        self.proc = await asyncio.create_subprocess_shell(
            self.command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            stdin=asyncio.subprocess.DEVNULL,
            **kw,
        )
        self._task = asyncio.create_task(self._pump())

    async def _pump(self) -> None:
        while True:
            chunk = await self.proc.stdout.read(8192)
            if not chunk:
                break
            text = self._dec.decode(chunk)
            if text:
                self._last = text[-1]
                _echo(text)
                self.out += text
                if len(self.out) > KEEP:
                    self.dropped += len(self.out) - KEEP
                    self.out = self.out[-KEEP:]
        self.rc = await self.proc.wait()
        if self._last != "\n":
            _echo("\n")
        self.done = True
        self.finished_at = time.monotonic()
        self._finished.set()

    @property
    def elapsed(self) -> int:
        return int((self.finished_at or time.monotonic()) - self.started)

    async def wait(self, timeout: float, ctx) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        ticks = 0
        while not self.done:
            left = deadline - loop.time()
            if left <= 0:
                return
            try:
                await asyncio.wait_for(self._finished.wait(), min(left, PING_SECONDS))
            except asyncio.TimeoutError:
                ticks += 1
                if ctx is not None:  # keeps clients that honor progress alive
                    try:
                        await ctx.report_progress(ticks, None, f"running {self.elapsed}s")
                    except Exception:
                        pass

    def take(self) -> str:
        out, dropped = self.out, self.dropped
        self.out, self.dropped = "", 0
        if len(out) > MAX_RETURN:
            dropped += len(out) - MAX_RETURN
            out = out[-MAX_RETURN:]
        return f"[truncated {dropped} chars]\n{out}" if dropped else out

    def signal(self, sig) -> None:
        if self.proc is None or self.proc.returncode is not None:
            return
        try:
            if _POSIX:
                os.killpg(self.proc.pid, sig)
            else:
                # Windows has no process groups: taskkill /T ends the whole tree
                # (the shell and everything it started), /F forces it.
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                    capture_output=True,
                    timeout=15,
                )
        except (ProcessLookupError, PermissionError, subprocess.SubprocessError, OSError):
            pass


def _kill_all() -> None:
    for job in _JOBS.values():
        job.signal(getattr(signal, "SIGKILL", signal.SIGTERM))


atexit.register(_kill_all)


def _reap() -> None:
    now = time.monotonic()
    for jid in [j for j, job in _JOBS.items() if job.done and now - job.finished_at > JOB_TTL]:
        del _JOBS[jid]


def _format(job: Job) -> str:
    out = job.take()
    if job.done:
        _JOBS.pop(job.id, None)
        return f"{out}\n[exit code: {job.rc}]" if job.rc != 0 else out
    return (
        f"{out}\n[still running: job_id={job.id}, {job.elapsed}s elapsed. "
        f'Call command_output(job_id="{job.id}") to wait for more, '
        f'or kill_command(job_id="{job.id}") to stop it.]'
    )


async def run_command(command: str, ctx: Context) -> str:
    """Execute a shell command on the host and return its combined stdout/stderr.

    Runs as a background job, so there is no time limit on the command itself. If it
    has not finished after ~45s this returns the output so far plus a job_id: call
    command_output(job_id) repeatedly until it reports completion. Each call is a
    fresh shell (cd/env do not persist) with stdin closed (use non-interactive flags).

    Args:
        command: The shell command to execute.
    """
    _reap()
    print(f"{PROMPT}{command}{RESET}", flush=True)
    job = Job(command)
    await job.start()
    _JOBS[job.id] = job
    await job.wait(WAIT_SECONDS, ctx)
    return _format(job)


async def command_output(job_id: str, ctx: Context, wait: float = 45) -> str:
    """Wait for a still-running command and return its new output.

    Returns output produced since the last call; when the command has finished, also
    its exit code (non-zero only) and the job is released.

    Args:
        job_id: The job_id returned by run_command.
        wait: Max seconds to wait for completion before returning (default 45, max 55).
    """
    job = _JOBS.get(job_id)
    if job is None:
        return f"[error: unknown or expired job_id {job_id}]"
    await job.wait(min(max(wait, 0), MAX_WAIT), ctx)
    return _format(job)


async def kill_command(job_id: str) -> str:
    """Stop a running command (SIGTERM, then SIGKILL) and return its remaining output.

    Args:
        job_id: The job_id returned by run_command.
    """
    job = _JOBS.get(job_id)
    if job is None:
        return f"[error: unknown or expired job_id {job_id}]"
    job.signal(signal.SIGTERM)
    await job.wait(5, None)
    if not job.done:
        job.signal(getattr(signal, "SIGKILL", signal.SIGTERM))
        await job.wait(3, None)
    return _format(job)


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def build_app(host: str = "127.0.0.1", port: int = 8000, public_url: str | None = None):
    """Return the Starlette app: authenticated Streamable HTTP (/mcp) and SSE (/sse)."""
    loopback = host in _LOOPBACK_HOSTS
    if public_url is None:
        if not loopback:
            raise ValueError("--public-url is required when binding a non-loopback host")
        public_url = f"http://127.0.0.1:{port}"
    public_url = public_url.rstrip("/")

    parsed = urlparse(public_url)
    if parsed.scheme != "https" and parsed.hostname not in _LOOPBACK_HOSTS:
        # The SDK insists on HTTPS issuers off-loopback; plain HTTP is allowed here
        # (clients must opt in, e.g. mcp-remote --allow-http). Prefer TLS via a proxy.
        _auth_routes.validate_issuer_url = lambda url: None

    provider = PairingProvider(public_url)
    mcp = FastMCP(
        "termigent",
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=public_url,
            resource_server_url=public_url,
            validate_token_resource=False,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    if not loopback:
        mcp.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        )

    @mcp.custom_route("/approve", methods=["GET", "POST"])
    async def approve(request):
        return await provider.approve(request)

    for fn in (run_command, command_output, kill_command):
        mcp.tool()(fn)

    # Streamable HTTP at /mcp (modern clients) plus legacy SSE at /sse, one auth.
    app = mcp.streamable_http_app()
    have = {getattr(r, "path", None) for r in app.routes}
    app.router.routes.extend(
        r for r in mcp.sse_app().routes if getattr(r, "path", None) not in have
    )
    return app
