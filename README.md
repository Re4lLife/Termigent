# Termigent

A universal [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server that exposes a system terminal over Server-Sent Events (SSE).

## Who it is for

Termigent is for people who prefer to stay in a graphical MCP client such as the Claude Desktop app and still want the assistant to run real shell commands, either on the local machine or on a remote server.

- **Local execution** — run `termigent` next to Claude Desktop and let Claude inspect files, run tools, and automate tasks on that machine.
- **Remote execution** — install `termigent` on a remote host, start it with `--host 0.0.0.0`, and let Claude operate that server through the same GUI.


Any GUI MCP client that supports remote SSE, or a stdio bridge such as `mcp-remote`, can use it.

## Requirements

- Python 3.10+

## Install

```bash
pip install termigent
```


## Usage

```bash
termigent                      # http://127.0.0.1:8000
termigent --port 3000
termigent --host 0.0.0.0 --port 8000 --public-url http://SERVER_IP:8000
```

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Interface to bind |
| `--port` | `8000` | Port to listen on |
| `--public-url` | `http://127.0.0.1:<port>` | URL clients use to reach the server. Required with a non-loopback `--host` |
| `--version` | | Print version |

The MCP endpoint is `http://<host>:<port>/sse`.

## Preview

![Termigent terminal showing the green prompt, white command, and light-gray output](https://raw.githubusercontent.com/Re4lLife/Termigent/main/assets/terminal.png)

## Tools

- `run_command(command)` — runs the command with the shell and returns combined stdout/stderr. A non-zero exit status is appended as `[exit code: N]`.
- `command_output(job_id, wait=150)` — commands run as background jobs, so there is no time limit. If a command is still running after ~150 s, `run_command` returns the output so far plus a `job_id`; call `command_output` until it finishes. This keeps every MCP request well under client timeouts.
- `kill_command(job_id)` — stop a running command.

Set `TERMIGENT_WAIT` (seconds, default `150`) to change how long one call waits.

In the server terminal, each call is shown as a green `agent@termigent:~$` prompt, a white command, and light-gray output:

```
agent@termigent:~$ pwd
/home/user
```


## Connect Claude Desktop

Claude Desktop brokers remote connectors through Anthropic's cloud, so a connector URL cannot reach your loopback address. Bridge the SSE endpoint through `mcp-remote` in the Desktop config instead. This requires Node.js, which provides `npx`.

**On the local machine** — start `termigent`, then add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "termigent": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://127.0.0.1:8000/sse"]
    }
  }
}
```

**On a remote server** — install termigent there and bind it to all interfaces:

```bash
termigent --host 0.0.0.0 --port 8000 --public-url http://SERVER_IP:8000
```

Then, on the machine running Claude Desktop, point the bridge at the server:

```json
{
  "mcpServers": {
    "termigent": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://SERVER_IP:8000/sse", "--allow-http"]
    }
  }
}
```


Restart Claude Desktop after changing its config so it initializes a new MCP session.

## Security

Termigent runs commands with the privileges of the user that started it, so every connection must be paired. Pairing is automatic; there is no key to generate or paste into a config.

1. A client connects. `mcp-remote` opens a browser page (OAuth with dynamic client registration and PKCE).
2. Termigent prints a one-time pairing code in its terminal (`🔐 Pairing request ... Code: 1234-5678`).
3. Type the code into the page. Done: the client stores its token and reconnects (and refreshes) silently, including after restarts.

Requests without a valid token get `401`. Codes expire after 5 minutes and are cancelled after 5 wrong attempts. Tokens are stored hashed in `~/.termigent/auth.json` (mode `0600`; override the directory with `TERMIGENT_HOME`). To revoke all clients, delete that file.

- Keep the default loopback bind for local use. For remote use, prefer HTTPS via a reverse proxy and set `--public-url https://...`; with plain `http://` the pairing code and tokens cross the network unencrypted, so also firewall the port to the client's address.
- Termigent is not a sandbox; commands can read, modify, and delete anything the host user can.

Only run it on systems you control and with clients you trust.

## License

MIT
