# Log Doctor MCP Server

**Let Claude or Cursor debug your log files — without uploading them anywhere.**

A zero-dependency [Model Context Protocol](https://modelcontextprotocol.io)
server (pure Python stdlib) plus CLI that analyses local log files: plain
text, JSON lines, syslog, Apache/nginx access logs, and gzip-rotated logs.
Repeated errors are clustered into signatures, incident timelines are one
question away, and secrets are redacted before anything reaches the model.

## Buy

**$15** — pay via PayPal: **https://www.paypal.me/FadhlurRahman185/15**

After paying, download/clone this repo and follow the setup below. Questions:
open a GitHub issue on this repo.

## Why

- **Private by design** — logs never leave your machine. No API keys, no
  network calls, no telemetry. Read-only and sandboxed to one folder.
- **Redaction built in** — API keys, tokens, passwords, bearer/JWT tokens and
  e-mail addresses are stripped from every result (IPs too, on request), so
  you don't paste credentials into a chat by accident.
- **Error clustering** — `database connection failed for user 12345` and
  `...for user 67890` become one signature with a count, first/last seen, and
  an example. Numbers, UUIDs, IPs, paths, URLs and quoted strings are folded.
- **Real log formats** — ISO-timestamp plain text, JSON lines
  (`timestamp`/`level`/`message` + common aliases, epoch timestamps, numeric
  syslog severities), syslog, Apache/nginx combined access logs (status
  codes map to levels), `.log.gz` rotations, and multi-line stack traces
  attached to their entry.
- **Works as a CLI too** — same engine, JSON output, scriptable.

## Tools

| Tool | What it does |
|---|---|
| `list_logs` | List log files in the sandboxed folder (recursive, sizes, mtimes) |
| `summarize_log` | Entry counts by level, time range, top 5 error clusters |
| `search_logs` | Substring/regex search with level + `since`/`until` filters and context entries |
| `error_clusters` | Group ERROR/FATAL/CRITICAL (optionally WARN) by normalised signature |
| `timeline` | Counts per minute/hour/day bucket, split by level |
| `tail_log` | Last N entries, optionally one level (e.g. last 20 ERRORs) |

## Setup (MCP)

Requires Python 3.8+. No dependencies to install.

1. Put this folder somewhere permanent and note the path to
   `log_doctor_mcp_server.py`.
2. Add it to your MCP client config (Claude Desktop / Claude Code / Cursor),
   pointing `--logs-dir` at the folder that contains your logs:

```json
{
  "mcpServers": {
    "log-doctor": {
      "command": "python3",
      "args": [
        "/absolute/path/to/log_doctor_mcp_server.py",
        "--logs-dir",
        "/absolute/path/to/your/logs"
      ]
    }
  }
}
```

See `example_config.json`. Restart your client, then ask things like:

- *"Summarise app.log — what broke?"*
- *"Cluster the errors in nginx/access.log"*
- *"When did the 502s start? Show the hourly timeline."*
- *"Search app.log for 'timeout' since 2026-12-19T08:00, with context."*

## CLI usage

```bash
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp list
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp summary app.log
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp clusters app.log --include-warn
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp timeline app.log --bucket hour
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp search app.log "timeout" --level ERROR --context 2
python3 log_doctor_mcp_server.py --logs-dir /var/log/myapp tail app.log --level ERROR --limit 20
```

All CLI output is JSON. `python3 log_doctor_mcp_server.py --help` shows every
option. Optionally `pip install .` to get a `log-doctor-mcp-server` command.

## Safety & limits

- Read-only. Paths must be relative and stay inside `--logs-dir`; absolute
  paths, `..` traversal and symlink escapes are rejected.
- Only `.log`, `.txt`, `.jsonl`, `.ndjson`, `.out`, `.err` files (optionally
  `.gz`) are read. Hidden files are skipped in listings.
- Caps: 100 MB per file, 2,000,000 lines scanned per operation, 500 entries
  returned per call, search holds up to 500,000 entries for context
  (summary/clusters/timeline/tail stream).
- Timestamps with a timezone are normalised to UTC; naive timestamps are
  taken as-is; syslog lines (no year) assume the current year.
- Redaction covers common credential shapes and e-mails, but it is a safety
  net, not a guarantee — still treat log output as sensitive.

## License

MIT — see `LICENSE`. Seller: Fadhlur Rahman
(https://github.com/boyreceipt-beep/log-doctor-mcp-server).
