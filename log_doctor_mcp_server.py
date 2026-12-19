#!/usr/bin/env python3
"""Log Doctor MCP Server — analyse local log files from Claude/Cursor.

A zero-dependency (Python stdlib only) Model Context Protocol server plus CLI
that lets an AI assistant investigate log files that never leave your machine:

  list_logs        list log files in the sandboxed folder
  summarize_log    entry/level counts, time range, top error clusters
  search_logs      substring/regex search with level + time filters, context
  error_clusters   group repeated errors into normalised signatures
  timeline         counts per minute/hour/day, split by level
  tail_log         the last N entries, optionally filtered by level

Supported formats: plain text with ISO timestamps, JSON lines
(timestamp/level/message and common aliases), syslog-style lines, Apache /
nginx combined access logs, and any of those gzip-compressed (.log.gz).
Multi-line stack traces are attached to the entry they belong to.

Safety: read-only, sandboxed to --logs-dir (path traversal, absolute paths and
symlink escapes are rejected), secrets and e-mail addresses are redacted from
every result, and file/entry/result sizes are capped. No API keys, no network.

Usage:
  python3 log_doctor_mcp_server.py --logs-dir /path/to/logs          # MCP stdio
  python3 log_doctor_mcp_server.py --logs-dir /path/to/logs list     # CLI
  python3 log_doctor_mcp_server.py --logs-dir /path/to/logs summary app.log
"""

import argparse
import gzip
import json
import os
import re
import sys
from collections import Counter, deque
from datetime import datetime, timezone

__version__ = "1.0.0"

MAX_FILE_BYTES = 100 * 1024 * 1024      # 100 MB per file (compressed size for .gz)
MAX_LINES = 2_000_000                   # lines scanned per operation
MAX_SEARCH_ENTRIES = 500_000            # entries search will hold for context
MAX_LIMIT = 500                         # max entries returned by one call
MAX_MESSAGE_CHARS = 4000                # per-entry text cap in results
MAX_LISTED_FILES = 1000
MAX_TIMELINE_BUCKETS = 1000

ALLOWED_EXTS = {".log", ".txt", ".jsonl", ".ndjson", ".out", ".err"}
LEVELS = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "CRITICAL", "UNKNOWN"]
ERROR_LEVELS = {"ERROR", "FATAL", "CRITICAL"}
_LEVEL_ALIASES = {"WARNING": "WARN", "ERR": "ERROR", "SEVERE": "ERROR"}
# syslog numeric severities 0-7
_SYSLOG_SEVERITY = {0: "CRITICAL", 1: "CRITICAL", 2: "CRITICAL", 3: "ERROR",
                    4: "WARN", 5: "INFO", 6: "INFO", 7: "DEBUG"}


class ToolError(Exception):
    """An error whose message is safe to show to the caller."""


# --------------------------------------------------------------------------
# Redaction — applied to every piece of log text that leaves this process.
# --------------------------------------------------------------------------

_REDACTIONS = [
    # URL credentials: https://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1[REDACTED]\3"),
    # Authorization: Bearer xxx / Bearer xxx
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]+"), r"\1[REDACTED]"),
    # key=value / key: value credential assignments
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|"
                r"secret|token|authorization)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED]"),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"), "[JWT]"),
    # Well-known token shapes
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[A-Z0-9]{16}\b"), "[REDACTED]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.DOTALL), "[PRIVATE KEY]"),
    # E-mail addresses
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
]
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def redact(text, redact_ips=False):
    if not text:
        return text
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    if redact_ips:
        text = _IPV4_RE.sub("[IP]", text)
    return text


# --------------------------------------------------------------------------
# Sandbox
# --------------------------------------------------------------------------

def _is_allowed_name(name):
    lower = name.lower()
    if lower.endswith(".gz"):
        lower = lower[:-3]
    return os.path.splitext(lower)[1] in ALLOWED_EXTS


class LogStore:
    def __init__(self, root):
        root = os.path.abspath(os.path.expanduser(root))
        if not os.path.isdir(root):
            raise ToolError("logs directory does not exist or is not a directory: %s" % root)
        self.root = os.path.realpath(root)

    def resolve(self, name):
        if not isinstance(name, str) or not name.strip():
            raise ToolError("file name is required")
        if os.path.isabs(name):
            raise ToolError("absolute paths are not allowed; use a path relative to the logs folder")
        if not _is_allowed_name(name):
            raise ToolError("unsupported file type (allowed: .log .txt .jsonl .ndjson "
                            ".out .err, optionally .gz): %s" % name)
        path = os.path.realpath(os.path.join(self.root, name))
        if path != self.root and not path.startswith(self.root + os.sep):
            raise ToolError("path escapes the logs folder: %s" % name)
        if not os.path.isfile(path):
            raise ToolError("log file not found: %s" % name)
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            raise ToolError("log file too large (%d bytes, cap is %d): %s"
                            % (size, MAX_FILE_BYTES, name))
        return path

    def list_logs(self):
        files = []
        skipped = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames
                                 if not d.startswith(".")
                                 and not os.path.islink(os.path.join(dirpath, d)))
            for filename in sorted(filenames):
                if filename.startswith(".") or not _is_allowed_name(filename):
                    continue
                full = os.path.join(dirpath, filename)
                real = os.path.realpath(full)
                if not real.startswith(self.root + os.sep):
                    skipped += 1
                    continue
                try:
                    stat = os.stat(real)
                except OSError:
                    skipped += 1
                    continue
                files.append({
                    "file": os.path.relpath(real, self.root),
                    "size_bytes": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
                })
                if len(files) >= MAX_LISTED_FILES:
                    return {"logs_dir": self.root, "count": len(files), "files": files,
                            "truncated": True, "skipped_outside_sandbox": skipped}
        return {"logs_dir": self.root, "count": len(files), "files": files,
                "truncated": False, "skipped_outside_sandbox": skipped}


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

_ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)"
    r"(Z|[+-]\d{2}:?\d{2})?")
_APACHE_RE = re.compile(
    r"\[(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})\]")
_SYSLOG_RE = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2}) "
    r"(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[\d+\])?:\s*(.*)$")
_LEVEL_RE = re.compile(
    r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRITICAL|SEVERE)\b")
_LEVEL_KV_RE = re.compile(r"(?i)\blevel\s*[:=]\s*\"?(trace|debug|info|warn|warning|"
                          r"error|err|fatal|critical|severe)\"?")
_STACK_RE = re.compile(
    r"^(\s|Traceback \(most recent call last\)|File \"|at [\w.$]+\(|"
    r"Caused by:|\.\.\. \d+ more|[\w.]+(?:Error|Exception):)")
_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _normalise_level(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return _SYSLOG_SEVERITY.get(int(value), "UNKNOWN")
    level = str(value).strip().upper()
    level = _LEVEL_ALIASES.get(level, level)
    return level if level in LEVELS else "UNKNOWN"


def _to_naive_utc(dt):
    """Aware datetimes become naive UTC so everything compares cleanly."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def parse_timestamp_value(value):
    """Parse an ISO string / epoch number / date into a naive datetime."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000.0 if value > 1e11 else float(value)
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    match = _ISO_RE.search(text)
    if match:
        return _parse_iso_match(match)
    try:
        return _to_naive_utc(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def _parse_iso_match(match):
    date_part, time_part, tz_part = match.group(1), match.group(2), match.group(3)
    fmt = "%Y-%m-%d %H:%M:%S.%f" if "." in time_part else "%Y-%m-%d %H:%M:%S"
    try:
        dt = datetime.strptime(date_part + " " + time_part, fmt)
    except ValueError:
        return None
    if tz_part:
        if tz_part == "Z":
            offset = "+0000"
        else:
            offset = tz_part.replace(":", "")
        try:
            aware = datetime.strptime(
                date_part + " " + time_part + " " + offset, fmt + " %z")
            return _to_naive_utc(aware)
        except ValueError:
            return dt
    return dt


def _clean_message(line, timestamp_span=None):
    message = line
    if timestamp_span:
        message = message[:timestamp_span[0]] + " " + message[timestamp_span[1]:]
    message = re.sub(r"^\s*[\[\(]?\d{1,2}:\d{2}:\d{2}[\]\)]?\s*", " ", message)
    message = re.sub(r"^\s*[\[\(]?\s*(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|"
                     r"FATAL|CRITICAL|SEVERE)\s*[\]\)]?\s*[:\-]?\s*", " ",
                     message, count=1)
    message = re.sub(r"\s+", " ", message).strip(" -:|")
    return message or line.strip()


def parse_line(line):
    """Return (timestamp, level, message) for one raw line, or None for blank."""
    stripped = line.strip()
    if not stripped:
        return None

    # JSON lines
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            ts_value = None
            for key in ("timestamp", "time", "ts", "@timestamp", "datetime", "date"):
                if key in obj:
                    ts_value = obj[key]
                    break
            level = "UNKNOWN"
            for key in ("level", "severity", "lvl", "log_level", "levelname"):
                if key in obj:
                    level = _normalise_level(obj[key])
                    break
            message = None
            for key in ("message", "msg", "event", "error", "text"):
                if isinstance(obj.get(key), str) and obj[key]:
                    message = obj[key]
                    break
            if message is None:
                message = stripped
            return parse_timestamp_value(ts_value), level, message

    # Apache / nginx combined access log
    apache = _APACHE_RE.search(line)
    if apache:
        day, mon, year, clock, tz = apache.groups()
        dt = None
        try:
            aware = datetime.strptime(
                "%s %s %s %s %s" % (day, mon, year, clock, tz),
                "%d %b %Y %H:%M:%S %z")
            dt = _to_naive_utc(aware)
        except ValueError:
            pass
        request = re.search(r'"([^"]*)"\s+(\d{3})\b', line)
        if request:
            status = int(request.group(2))
            level = "ERROR" if status >= 500 else "WARN" if status >= 400 else "INFO"
            return dt, level, "%s -> %d" % (request.group(1), status)
        return dt, "UNKNOWN", _clean_message(line, apache.span())

    # Syslog
    syslog = _SYSLOG_RE.match(line)
    if syslog:
        mon, day, clock, _host, program, rest = syslog.groups()
        dt = None
        try:
            dt = datetime.strptime(
                "%d %s %s %s" % (datetime.now().year, mon, day, clock),
                "%Y %b %d %H:%M:%S")
        except ValueError:
            pass
        level_match = _LEVEL_RE.search(rest[:80])
        level = _normalise_level(level_match.group(1)) if level_match else "UNKNOWN"
        return dt, level, "%s: %s" % (program, _clean_message(rest))

    # Plain text, usually with an ISO timestamp
    iso = _ISO_RE.search(line[:64])
    dt = _parse_iso_match(iso) if iso else None
    kv = _LEVEL_KV_RE.search(line)
    if kv:
        level = _normalise_level(kv.group(1))
    else:
        head = line[:120]
        level_match = _LEVEL_RE.search(head)
        level = _normalise_level(level_match.group(1)) if level_match else "UNKNOWN"
    message = _clean_message(line, iso.span() if iso else None)
    return dt, level, message


def iter_entries(path):
    """Yield entry dicts, attaching stack-trace lines to their entry."""
    opener = gzip.open if path.lower().endswith(".gz") else open
    current = None
    in_traceback = False
    line_count = 0
    try:
        handle = opener(path, "rt", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ToolError("cannot open log file: %s" % exc)
    with handle:
        for raw in handle:
            line_count += 1
            if line_count > MAX_LINES:
                raise ToolError("log file has more than %d lines; split it or "
                                "analyse a smaller slice" % MAX_LINES)
            line = raw.rstrip("\r\n")
            if "\x00" in line:
                raise ToolError("file looks binary, not a text log")
            if not line.strip():
                in_traceback = False
                continue
            is_continuation = current is not None and (
                line[:1] in (" ", "\t")
                or _STACK_RE.match(line) is not None
                or in_traceback)
            if is_continuation and not _ISO_RE.match(line.strip()[:32]):
                current["continuation"].append(line.strip())
                if "Traceback (most recent call last)" in line:
                    in_traceback = True
                continue
            if current is not None:
                yield current
            in_traceback = "Traceback (most recent call last)" in line
            timestamp, level, message = parse_line(line)
            current = {
                "line": line_count,
                "timestamp": timestamp,
                "level": level,
                "message": message,
                "continuation": [],
            }
    if current is not None:
        yield current


def public_entry(entry, redact_ips=False):
    message = entry["message"]
    if entry["continuation"]:
        message = message + "\n" + "\n".join(entry["continuation"])
    message = redact(message, redact_ips)
    if len(message) > MAX_MESSAGE_CHARS:
        message = message[:MAX_MESSAGE_CHARS] + "…[truncated]"
    return {
        "line": entry["line"],
        "timestamp": entry["timestamp"].isoformat(timespec="seconds")
                     if entry["timestamp"] else None,
        "level": entry["level"],
        "message": message,
    }


# --------------------------------------------------------------------------
# Error clustering
# --------------------------------------------------------------------------

_CLUSTER_SUBS = [
    # credential assignments (already redacted) must not split a cluster
    (re.compile(r"(?i)\b\w*(?:key|token|password|passwd|secret|authorization)\w*"
                r"\s*[:=]\s*\[REDACTED\]"), ""),
    (re.compile(r"(?i)\bbearer\s+\[REDACTED\]"), ""),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "[UUID]"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[EMAIL]"),
    (re.compile(r"https?://\S+"), "[URL]"),
    (re.compile(r"(?:/[\w.\-]+){2,}"), "[PATH]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "[IP]"),
    (re.compile(r"\"[^\"]*\""), '"…"'),
    (re.compile(r"'[^']*'"), "'…'"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "[HEX]"),
    (re.compile(r"\b[0-9a-fA-F]{16,}\b"), "[HEX]"),
    # numbers glued to a unit: 3000ms, 5s, 90%, 512MB
    (re.compile(r"(?i)\b\d+(?:\.\d+)?\s*(ms|secs?|seconds?|mins?|minutes?|"
                r"hours?|kb|mb|gb|tb|bytes?|%|s|m|h)\b"), r"#\1"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "#"),
]


def cluster_signature(message):
    signature = redact(message)
    for pattern, replacement in _CLUSTER_SUBS:
        signature = pattern.sub(replacement, signature)
    signature = re.sub(r"\s+", " ", signature).strip()
    return signature[:200] or "(empty message)"


def collect_clusters(entries, include_warn=False):
    wanted = ERROR_LEVELS | ({"WARN"} if include_warn else set())
    clusters = {}
    for entry in entries:
        if entry["level"] not in wanted:
            continue
        signature = cluster_signature(entry["message"])
        cluster = clusters.get(signature)
        if cluster is None:
            cluster = clusters[signature] = {
                "signature": signature, "count": 0, "levels": Counter(),
                "first_seen": None, "last_seen": None,
                "example": None, "example_line": entry["line"],
                "sample_lines": [],
            }
        cluster["count"] += 1
        cluster["levels"][entry["level"]] += 1
        ts = entry["timestamp"]
        if ts is not None:
            if cluster["first_seen"] is None or ts < cluster["first_seen"]:
                cluster["first_seen"] = ts
            if cluster["last_seen"] is None or ts > cluster["last_seen"]:
                cluster["last_seen"] = ts
        if cluster["example"] is None:
            cluster["example"] = entry
        if len(cluster["sample_lines"]) < 5:
            cluster["sample_lines"].append(entry["line"])
    ranked = sorted(clusters.values(), key=lambda c: (-c["count"], c["signature"]))
    return ranked


def public_cluster(cluster, redact_ips=False):
    return {
        "signature": cluster["signature"],
        "count": cluster["count"],
        "levels": dict(cluster["levels"]),
        "first_seen": cluster["first_seen"].isoformat(timespec="seconds")
                      if cluster["first_seen"] else None,
        "last_seen": cluster["last_seen"].isoformat(timespec="seconds")
                     if cluster["last_seen"] else None,
        "example_line": cluster["example_line"],
        "example": public_entry(cluster["example"], redact_ips)["message"],
        "sample_lines": cluster["sample_lines"],
    }


# --------------------------------------------------------------------------
# Operations (shared by MCP tools and the CLI)
# --------------------------------------------------------------------------

def _check_limit(value, default, name="limit"):
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError("%s must be an integer" % name)
    if value < 1 or value > MAX_LIMIT:
        raise ToolError("%s must be between 1 and %d" % (name, MAX_LIMIT))
    return value


def _check_level(value):
    if value is None:
        return None
    level = _normalise_level(value)
    if level == "UNKNOWN" and str(value).strip().upper() != "UNKNOWN":
        raise ToolError("unknown level %r (use one of: %s)"
                        % (value, ", ".join(LEVELS)))
    return level


def _check_bool(value, name):
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ToolError("%s must be true or false" % name)
    return value


def _parse_bound(value, name):
    if value is None:
        return None
    parsed = parse_timestamp_value(value)
    if parsed is None:
        # allow a bare date
        try:
            parsed = datetime.strptime(str(value).strip(), "%Y-%m-%d")
        except ValueError:
            raise ToolError("%s must be an ISO date/time, got %r" % (name, value))
    return parsed


def op_summarize(store, args):
    name = args.get("file")
    path = store.resolve(name)
    redact_ips = _check_bool(args.get("redact_ips"), "redact_ips")
    levels = Counter()
    total = 0
    continuation_lines = 0
    first_ts = last_ts = None
    timestamped = 0

    def counted():
        nonlocal total, continuation_lines, first_ts, last_ts, timestamped
        for entry in iter_entries(path):
            total += 1
            continuation_lines += len(entry["continuation"])
            levels[entry["level"]] += 1
            ts = entry["timestamp"]
            if ts is not None:
                timestamped += 1
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
            yield entry

    clusters = collect_clusters(counted(), include_warn=False)
    return {
        "file": name,
        "size_bytes": os.path.getsize(path),
        "entries": total,
        "continuation_lines": continuation_lines,
        "levels": {level: levels.get(level, 0) for level in LEVELS
                   if levels.get(level, 0)},
        "error_entries": sum(levels.get(level, 0) for level in ERROR_LEVELS),
        "timestamped_entries": timestamped,
        "first_timestamp": first_ts.isoformat(timespec="seconds") if first_ts else None,
        "last_timestamp": last_ts.isoformat(timespec="seconds") if last_ts else None,
        "distinct_error_signatures": len(clusters),
        "top_error_clusters": [public_cluster(c, redact_ips) for c in clusters[:5]],
    }


def op_search(store, args):
    name = args.get("file")
    path = store.resolve(name)
    query = args.get("query")
    if not isinstance(query, str) or not query:
        raise ToolError("query is required and must be a non-empty string")
    use_regex = _check_bool(args.get("regex"), "regex")
    case_sensitive = _check_bool(args.get("case_sensitive"), "case_sensitive")
    redact_ips = _check_bool(args.get("redact_ips"), "redact_ips")
    level = _check_level(args.get("level"))
    limit = _check_limit(args.get("limit"), 50)
    context = args.get("context_lines", 0)
    if isinstance(context, bool) or not isinstance(context, int) \
            or context < 0 or context > 5:
        raise ToolError("context_lines must be an integer between 0 and 5")
    since = _parse_bound(args.get("since"), "since")
    until = _parse_bound(args.get("until"), "until")
    if since and until and since > until:
        raise ToolError("since must not be after until")
    if use_regex:
        try:
            pattern = re.compile(query, 0 if case_sensitive else re.IGNORECASE)
        except re.error as exc:
            raise ToolError("invalid regex: %s" % exc)
    needle = query if case_sensitive else query.lower()

    entries = []
    for entry in iter_entries(path):
        entries.append(entry)
        if len(entries) > MAX_SEARCH_ENTRIES:
            raise ToolError("log has more than %d entries; search a smaller "
                            "slice (summary/clusters/timeline stream instead)"
                            % MAX_SEARCH_ENTRIES)

    matches = []
    total_matches = 0
    for index, entry in enumerate(entries):
        if level and entry["level"] != level:
            continue
        ts = entry["timestamp"]
        if since and (ts is None or ts < since):
            continue
        if until and (ts is None or ts > until):
            continue
        haystack = entry["message"]
        if entry["continuation"]:
            haystack += "\n" + "\n".join(entry["continuation"])
        if use_regex:
            found = pattern.search(haystack) is not None
        elif case_sensitive:
            found = needle in haystack
        else:
            found = needle in haystack.lower()
        if not found:
            continue
        total_matches += 1
        if len(matches) < limit:
            match = public_entry(entry, redact_ips)
            if context:
                match["context_before"] = [
                    public_entry(e, redact_ips)
                    for e in entries[max(0, index - context):index]]
                match["context_after"] = [
                    public_entry(e, redact_ips)
                    for e in entries[index + 1:index + 1 + context]]
            matches.append(match)
    return {"file": name, "query": query, "total_matches": total_matches,
            "returned": len(matches), "truncated": total_matches > len(matches),
            "matches": matches}


def op_clusters(store, args):
    name = args.get("file")
    path = store.resolve(name)
    include_warn = _check_bool(args.get("include_warn"), "include_warn")
    redact_ips = _check_bool(args.get("redact_ips"), "redact_ips")
    limit = _check_limit(args.get("limit"), 20)
    clusters = collect_clusters(iter_entries(path), include_warn=include_warn)
    return {"file": name, "include_warn": include_warn,
            "distinct_signatures": len(clusters),
            "total_clustered_entries": sum(c["count"] for c in clusters),
            "clusters": [public_cluster(c, redact_ips) for c in clusters[:limit]]}


def op_timeline(store, args):
    name = args.get("file")
    path = store.resolve(name)
    bucket = args.get("bucket", "hour")
    if bucket not in ("minute", "hour", "day"):
        raise ToolError("bucket must be one of: minute, hour, day")
    buckets = {}
    untimestamped = 0
    for entry in iter_entries(path):
        ts = entry["timestamp"]
        if ts is None:
            untimestamped += 1
            continue
        if bucket == "minute":
            key = ts.strftime("%Y-%m-%dT%H:%M")
        elif bucket == "hour":
            key = ts.strftime("%Y-%m-%dT%H:00")
        else:
            key = ts.strftime("%Y-%m-%d")
        slot = buckets.setdefault(key, {"bucket": key, "total": 0, "levels": Counter()})
        slot["total"] += 1
        slot["levels"][entry["level"]] += 1
        if len(buckets) > MAX_TIMELINE_BUCKETS:
            raise ToolError("more than %d %s buckets; use a larger bucket size"
                            % (MAX_TIMELINE_BUCKETS, bucket))
    series = [{"bucket": slot["bucket"], "total": slot["total"],
               "levels": dict(slot["levels"])}
              for _key, slot in sorted(buckets.items())]
    return {"file": name, "bucket": bucket, "untimestamped_entries": untimestamped,
            "buckets": series}


def op_tail(store, args):
    name = args.get("file")
    path = store.resolve(name)
    level = _check_level(args.get("level"))
    redact_ips = _check_bool(args.get("redact_ips"), "redact_ips")
    limit = _check_limit(args.get("limit"), 50)
    kept = deque(maxlen=limit)
    total = 0
    for entry in iter_entries(path):
        if level and entry["level"] != level:
            continue
        total += 1
        kept.append(entry)
    return {"file": name, "level": level, "matching_entries": total,
            "returned": len(kept),
            "entries": [public_entry(e, redact_ips) for e in kept]}


# --------------------------------------------------------------------------
# MCP server (stdio, JSON-RPC 2.0)
# --------------------------------------------------------------------------

_FILE_PROP = {"type": "string",
              "description": "Log file path relative to the logs folder, "
                             "e.g. app.log or nginx/access.log.gz"}
_REDACT_IPS_PROP = {"type": "boolean",
                    "description": "Also redact IPv4 addresses (secrets and "
                                   "e-mails are always redacted). Default false."}

TOOLS = [
    {
        "name": "list_logs",
        "description": "List log files (.log/.txt/.jsonl/.ndjson/.out/.err, "
                       "optionally .gz) in the sandboxed logs folder, with "
                       "sizes and modification times.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": lambda store, args: store.list_logs(),
    },
    {
        "name": "summarize_log",
        "description": "Summarise one log file: entry counts by level, time "
                       "range, and the top 5 error clusters. Start here.",
        "inputSchema": {"type": "object",
                        "properties": {"file": _FILE_PROP,
                                       "redact_ips": _REDACT_IPS_PROP},
                        "required": ["file"]},
        "handler": op_summarize,
    },
    {
        "name": "search_logs",
        "description": "Search one log file by substring or regex, with "
                       "optional level and since/until filters and context "
                       "entries around each match. Results are redacted.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "file": _FILE_PROP,
                            "query": {"type": "string"},
                            "regex": {"type": "boolean", "description": "Treat query as a regular expression. Default false."},
                            "case_sensitive": {"type": "boolean", "description": "Default false."},
                            "level": {"type": "string", "enum": LEVELS},
                            "since": {"type": "string", "description": "ISO date/time lower bound (inclusive)."},
                            "until": {"type": "string", "description": "ISO date/time upper bound (inclusive)."},
                            "limit": {"type": "integer", "description": "Max matches returned, 1-500. Default 50."},
                            "context_lines": {"type": "integer", "description": "Context entries before/after each match, 0-5. Default 0."},
                            "redact_ips": _REDACT_IPS_PROP,
                        },
                        "required": ["file", "query"]},
        "handler": op_search,
    },
    {
        "name": "error_clusters",
        "description": "Group ERROR/FATAL/CRITICAL entries (optionally WARN) "
                       "into normalised signatures — numbers, UUIDs, IPs, "
                       "paths and quoted strings are folded — ranked by "
                       "count with first/last seen and an example.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "file": _FILE_PROP,
                            "include_warn": {"type": "boolean", "description": "Default false."},
                            "limit": {"type": "integer", "description": "Max clusters returned, 1-500. Default 20."},
                            "redact_ips": _REDACT_IPS_PROP,
                        },
                        "required": ["file"]},
        "handler": op_clusters,
    },
    {
        "name": "timeline",
        "description": "Count entries per minute/hour/day bucket, split by "
                       "level — spot when an incident started or spiked.",
        "inputSchema": {"type": "object",
                        "properties": {
                            "file": _FILE_PROP,
                            "bucket": {"type": "string", "enum": ["minute", "hour", "day"],
                                       "description": "Default hour."},
                        },
                        "required": ["file"]},
        "handler": op_timeline,
    },
    {
        "name": "tail_log",
        "description": "Return the last N entries of a log file, optionally "
                       "only one level (e.g. the last 20 ERRORs).",
        "inputSchema": {"type": "object",
                        "properties": {
                            "file": _FILE_PROP,
                            "level": {"type": "string", "enum": LEVELS},
                            "limit": {"type": "integer", "description": "1-500. Default 50."},
                            "redact_ips": _REDACT_IPS_PROP,
                        },
                        "required": ["file"]},
        "handler": op_tail,
    },
]
_TOOLS_BY_NAME = {tool["name"]: tool for tool in TOOLS}


def _send(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def serve_mcp(store):
    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            request = json.loads(raw_line)
        except ValueError:
            _send({"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(request, dict):
            _send({"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32600, "message": "Invalid Request"}})
            continue
        method = request.get("method")
        request_id = request.get("id")
        params = request.get("params") or {}
        if request_id is None:
            continue  # notification, e.g. notifications/initialized
        if method == "initialize":
            _send({"jsonrpc": "2.0", "id": request_id, "result": {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "log-doctor-mcp-server",
                               "version": __version__},
            }})
        elif method == "ping":
            _send({"jsonrpc": "2.0", "id": request_id, "result": {}})
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": [
                {"name": t["name"], "description": t["description"],
                 "inputSchema": t["inputSchema"]} for t in TOOLS]}})
        elif method == "tools/call":
            tool = _TOOLS_BY_NAME.get(params.get("name"))
            if tool is None:
                _send({"jsonrpc": "2.0", "id": request_id,
                       "error": {"code": -32602,
                                 "message": "Unknown tool: %s" % params.get("name")}})
                continue
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                arguments = {}
            try:
                result = tool["handler"](store, arguments)
                _send({"jsonrpc": "2.0", "id": request_id, "result": {
                    "content": [{"type": "text",
                                 "text": json.dumps(result, indent=2)}],
                    "isError": False}})
            except ToolError as exc:
                _send({"jsonrpc": "2.0", "id": request_id, "result": {
                    "content": [{"type": "text", "text": "Error: %s" % exc}],
                    "isError": True}})
            except Exception as exc:  # never crash the server on one call
                _send({"jsonrpc": "2.0", "id": request_id, "result": {
                    "content": [{"type": "text",
                                 "text": "Error: unexpected failure: %s" % exc}],
                    "isError": True}})
        else:
            _send({"jsonrpc": "2.0", "id": request_id,
                   "error": {"code": -32601,
                             "message": "Method not found: %s" % method}})


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="log-doctor-mcp-server",
        description="Analyse local log files from Claude/Cursor (MCP) or the "
                    "terminal (CLI). Read-only, sandboxed, secrets redacted.")
    parser.add_argument("--logs-dir", default=".",
                        help="folder containing log files (default: current folder)")
    parser.add_argument("--version", action="version",
                        version="log-doctor-mcp-server %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="run the MCP stdio server (default with no command)")
    sub.add_parser("list", help="list log files in --logs-dir")

    p = sub.add_parser("summary", help="summarise one log file")
    p.add_argument("file")
    p.add_argument("--redact-ips", action="store_true")

    p = sub.add_parser("search", help="search one log file")
    p.add_argument("file")
    p.add_argument("query")
    p.add_argument("--regex", action="store_true")
    p.add_argument("--case-sensitive", action="store_true")
    p.add_argument("--level")
    p.add_argument("--since")
    p.add_argument("--until")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--context", type=int, default=0, dest="context_lines")
    p.add_argument("--redact-ips", action="store_true")

    p = sub.add_parser("clusters", help="group repeated errors by signature")
    p.add_argument("file")
    p.add_argument("--include-warn", action="store_true")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--redact-ips", action="store_true")

    p = sub.add_parser("timeline", help="counts per minute/hour/day bucket")
    p.add_argument("file")
    p.add_argument("--bucket", choices=["minute", "hour", "day"], default="hour")

    p = sub.add_parser("tail", help="last N entries, optionally one level")
    p.add_argument("file")
    p.add_argument("--level")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--redact-ips", action="store_true")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        store = LogStore(args.logs_dir)
    except ToolError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1
    if args.command in (None, "serve"):
        serve_mcp(store)
        return 0
    handlers = {
        "list": lambda: store.list_logs(),
        "summary": lambda: op_summarize(store, vars(args)),
        "search": lambda: op_search(store, vars(args)),
        "clusters": lambda: op_clusters(store, vars(args)),
        "timeline": lambda: op_timeline(store, vars(args)),
        "tail": lambda: op_tail(store, vars(args)),
    }
    try:
        result = handlers[args.command]()
    except ToolError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
