#!/usr/bin/env python3
"""Weekly report of the inbound blocks (D16), run by the Sunday LaunchAgent.

Reads the week's daily capture files (syslog/spark-YYYY-MM-DD.log, plain or .gz) and counts the
inbound rows the gateway blocked: how many, from which sources, against which ports. The week is
the seven capture days ending the Saturday before the run (Sunday to Saturday). Resolves the
sources' networks with Team Cymru's bulk whois (one query, TCP 43), adds the week's lines of
syslog/alerts.jsonl, the feed's changes and the daily checks' outcome, renders one Telegram HTML
message (render) and, with --send, posts it. It takes no lock and writes nothing but the message.
"""
import argparse
import html
import json
import re
import socket
import sys
import traceback
from collections import Counter
from datetime import date, datetime, time, timedelta
from pathlib import Path

import capture_watcher
import spark_brief
import spark_logs
import telegram_api
import vt_check

BLOCK_RE = re.compile(r'Action="(?:drop|reject|prevent|block)"', re.I)
XLATESRC_RE = re.compile(r'xlatesrc="([^"]+)"')

WHOIS_HOST, WHOIS_PORT, WHOIS_TIMEOUT = "whois.cymru.com", 43, 60

# Rows the gateway judged by the source's reputation alone (capture_watcher.QUIET_INBOUND_TYPES).
QUIET_INBOUND_TYPES = capture_watcher.QUIET_INBOUND_TYPES

PORT_NAMES = {
    ("tcp", 21): "FTP", ("tcp", 22): "SSH", ("tcp", 23): "Telnet", ("tcp", 25): "SMTP",
    ("tcp", 80): "Web", ("tcp", 443): "Web", ("tcp", 445): "SMB", ("tcp", 1433): "SQL Server",
    ("tcp", 2323): "Telnet", ("tcp", 3306): "MySQL", ("tcp", 3389): "RDP", ("tcp", 5555): "ADB",
    ("tcp", 5900): "VNC", ("tcp", 6379): "Redis", ("tcp", 7547): "TR-069", ("tcp", 8080): "Web",
    ("tcp", 34567): "Recorders", ("tcp", 37215): "Huawei routers", ("tcp", 52869): "Realtek routers",
    ("udp", 53): "DNS", ("udp", 123): "NTP", ("udp", 161): "SNMP", ("udp", 1900): "UPnP",
    ("udp", 5060): "SIP",
}
# The labels that point at Mirai-style botnets hunting for telnet and recorders.
MIRAI_LABELS = ("Telnet 23", "Telnet 2323", "Recorders 34567")
# Research scanners by AS number (names checked against Team Cymru's whois).
SCANNER_ASNS = {209334: "Modat", 213412: "ONYPHE", 398324: "Censys", 398705: "Censys", 398722: "Censys"}


def week(today):
    """(first, last): the seven days ending on the latest Saturday strictly before today."""
    last = today - timedelta(days=(today.weekday() - 5) % 7 or 7)
    return last - timedelta(days=6), last


def category(entry):
    """The label a blocked row is counted under."""
    if entry.get("Protection Type", "").strip().lower() in QUIET_INBOUND_TYPES:
        return "Bad reputation"
    if entry.get("proto") == "1":
        return "Ping"
    svc = entry.get("svc", "").strip()
    proto = {"6": "tcp", "17": "udp"}.get(entry.get("proto"))
    if svc.isdigit():
        name = PORT_NAMES.get((proto, int(svc)))
        return f"{name} {svc}" if name else f"Port {svc}"
    return "Other"


def count_blocks(capture_dir, first, last):
    """The inbound blocked rows of the days first..last: attempts, rows per source and per category,
    the sources per category, and the days that have no capture."""
    attempts, sources, categories, category_sources, missing = 0, Counter(), Counter(), {}, []
    day = first
    while day <= last:
        f = spark_logs._open_capture(Path(capture_dir) / f"spark-{day:%Y-%m-%d}.log")
        day += timedelta(days=1)
        if f is None:
            missing.append(day - timedelta(days=1))
            continue
        with f:
            lines = [line.rstrip("\n") for line in f if line.strip()]
        wan = spark_logs._learn_wan_ip({"xlatesrc": v} for line in lines for v in XLATESRC_RE.findall(line))
        for line in lines:
            if not BLOCK_RE.search(line):
                continue
            entry = spark_logs.parse_entry(line)
            if "system" in entry or not BLOCK_RE.search(f'Action="{entry.get("Action", "")}"'):
                continue
            src, dst = spark_logs._ip(entry.get("src", "")), spark_logs._ip(entry.get("dst", ""))
            if src is None or dst is None or not src.is_global or dst.is_private or str(src) == wan:
                continue
            product = entry.get("ProductName")
            if product != "VPN-1 & FireWall-1" and product not in spark_logs.TP_BLADES:
                continue
            label = category(entry)
            attempts += 1
            sources[str(src)] += 1
            categories[label] += 1
            category_sources.setdefault(label, set()).add(str(src))
    return {"attempts": attempts, "sources": sources, "categories": categories,
            "category_sources": category_sources, "missing": missing}


def whois(addresses, connect=socket.create_connection, timeout=WHOIS_TIMEOUT):
    """address -> (asn, country, AS name) from one bulk query to Team Cymru. Addresses the answer
    lacks or garbles are absent; a network failure (OSError, socket.timeout) propagates."""
    addresses = list(addresses)
    if not addresses:
        return {}
    sock = connect((WHOIS_HOST, WHOIS_PORT), timeout)
    try:
        sock.sendall(("begin\nverbose\n" + "\n".join(addresses) + "\nend\n").encode("ascii"))
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        close = getattr(sock, "close", None)
        if close:
            close()
    result = {}
    for line in b"".join(chunks).decode("utf-8", "replace").splitlines():
        fields = [part.strip() for part in line.split("|")]
        if len(fields) < 7 or not fields[0].isdigit() or not fields[1]:
            continue
        result[fields[1]] = (int(fields[0]), fields[3], "|".join(fields[6:]).strip())
    return result


def network_name(as_name):
    """A short readable network name from an AS name: "KIXS-AS-KR-KR - Korea Telecom, KR" -> "Korea Telecom"."""
    name = as_name.split(" - ", 1)[1] if " - " in as_name else as_name
    name = re.sub(r", [A-Z]{2}$", "", name.strip())
    return name[:40]


# ---- the verdict, the feed's week, the daily checks, the message and sending it ----

RUN_START = "Daily check starting"
BRIEF_STEP = ("Brief sent to Telegram", "Nothing got through; no brief sent.", "the brief was not sent",
              "printing the brief instead")
LOG_TIME_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ")
DEFAULT_DAILY_LOG = Path.home() / "Library" / "Logs" / "spark-ioc-feed" / "daily-check.log"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December")
WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
TABLE_NAMED = 5  # named labels in the "What they tried" table, besides the busiest unnamed port and Bad reputation


def alert_counts(path, start, end):
    """kind -> the dates of the alert records in [start, end): "through" (kinds through and added),
    "blocked" and "reported". Lines that are not JSON objects with a parsable time are skipped."""
    result = {"through": [], "blocked": [], "reported": []}
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result
    for line in text.splitlines():
        try:
            record = json.loads(line)
            when = datetime.fromisoformat(record["time"])
            kind = {"added": "through"}.get(record["kind"], record["kind"])
            if kind in result and start <= when < end:
                result[kind].append(when.date())
        except (ValueError, TypeError, KeyError):  # cut, hand-edited or not an object
            continue
    return result


def _feed_values(feed_path, commit):
    """The VALUE column of the feed at `commit` (the empty tree when None)."""
    if commit is None:
        return set()
    text = spark_brief._git(Path(feed_path).parent, "show", f"{commit}:./{Path(feed_path).name}")
    return {fields[1] for fields in map(spark_brief._fields, (text or "").splitlines()) if fields}


def feed_changes(feed_path, start, end):
    """(added, removed): feed rows by VALUE between the last commit before `start` and the last before
    `end`. (0, 0) outside a repository."""
    commits = []
    for when in (start, end):
        out = spark_brief._git(Path(feed_path).parent, "rev-list", "-1", f"--before={when.isoformat()}", "HEAD",
                               "--", Path(feed_path).name)
        if out is None:
            return 0, 0
        commits.append(out.strip() or None)
    old, new = (_feed_values(feed_path, commit) for commit in commits)
    return len(new - old), len(old - new)


def checks(log_text, start, end):
    """The daily checks whose start falls in [start, end), from the daily check's log: how many
    started and finished, the stops by name, whether the last one is still running, and how many single
    lookups failed."""
    runs = []  # [start time, [lines]]
    for line in log_text.splitlines():
        stamp = LOG_TIME_RE.match(line)
        if stamp and line[stamp.end():].startswith(RUN_START):
            try:
                runs.append([datetime.strptime(stamp.group(1), "%Y-%m-%d %H:%M:%S"), []])
            except ValueError:
                pass
        if runs:
            runs[-1][1].append(line)
    result = {"started": 0, "finished": 0, "stops": [], "running": False, "failed_lookups": 0}
    for position, (began, lines) in enumerate(runs):
        if not start <= began < end:
            continue
        text = "\n".join(lines)
        result["started"] += 1
        result["finished"] += any(step in text for step in BRIEF_STEP)
        for marker, name in (("Lookup quota reached", "lookup quota"),
                             ("The reputation service did not answer", "service did not answer")):
            if marker in text:
                result["stops"].append(name)
        for line in lines:
            failed = spark_brief.LOOKUP_ERROR_RE.match(line.strip())
            if failed and failed.group(1) in ("error", "unreachable"):
                result["failed_lookups"] += 1
        if position == len(runs) - 1:
            result["running"] = "Daily check done" not in text and "ERROR:" not in text
    return result


def _addresses(n):
    return f"{n:,} address" + ("" if n == 1 else "es")


def _esc(text):
    return html.escape(str(text), quote=False)


def _date_range(first, last):
    if first.month == last.month:
        return f"{first.day} to {last.day} {MONTHS[last.month - 1]}"
    return f"{first.day} {MONTHS[first.month - 1]} to {last.day} {MONTHS[last.month - 1]}"


def _days(dates):
    return ", ".join(WEEKDAYS[d.weekday()] for d in sorted(set(dates)))


def _tried_table(counts):
    categories = counts["categories"]
    unnamed = [(n, label) for label, n in categories.items() if label.startswith("Port ")]
    named = sorted(((n, label) for label, n in categories.items()
                    if not label.startswith("Port ") and label != "Bad reputation"), reverse=True)
    shown = sorted(([max(unnamed)] if unnamed else [])
                   + ([(categories["Bad reputation"], "Bad reputation")] if "Bad reputation" in categories else [])
                   + named[:TABLE_NAMED], key=lambda item: (-item[0], item[1]))
    rest = counts["attempts"] - sum(n for n, _ in shown)
    rows = [(label, f"{n:,}") for n, label in shown] + ([("Everything else", f"{rest:,}")] if rest > 0 else [])
    return rows, (max(unnamed)[1] if unnamed else None)


def _pre(rows):
    left = max(len(row[0]) for row in rows)
    right = max(len(row[1]) for row in rows)
    return "<pre>" + "\n".join(f"{_esc(row[0].ljust(left))}  {row[1].rjust(right)}"
                               + (f"  {_esc(row[2])}" if len(row) > 2 else "") for row in rows) + "</pre>"


def render(first, last, verdict, counts, info, feed, runs):
    """The weekly report as Telegram HTML. `info` (address -> (asn, cc, AS name)) is None when the
    lookup failed."""
    attempts, sources = counts["attempts"], counts["sources"]
    out = [f"<b>Weekly report, {_date_range(first, last)}</b>", ""]
    lines = [f"{label}: {len(verdict[kind])} ({_days(verdict[kind])})"
             for kind, label in (("through", "Got through"), ("blocked", "Blocked, check the device"),
                                 ("reported", "Possibly bad, not added")) if verdict[kind]]
    out += lines or ["Nothing got through. No device reached a listed address."]
    out += ["", f"Blocked <b>{attempts:,}</b> attempts from <b>{len(sources):,}</b> addresses."]

    who = ["Named attacker group: none found."]
    if attempts:
        rows, unnamed = _tried_table(counts)
        out += ["", "<b>What they tried</b>", _pre(rows)]
        if unnamed:
            out.append(f"{_esc(unnamed)} came from {_addresses(len(counts['category_sources'][unnamed]))}.")

        out += ["", "<b>Where from</b>"]
        if info:
            by_country, by_network = Counter(), Counter()
            for address, n in sources.items():
                if address in info:
                    by_country[info[address][1]] += n
                    by_network[(info[address][0], network_name(info[address][2]))] += n
            countries = [f"{_esc(cc)} {round(100 * n / attempts)}%" for cc, n in by_country.most_common(5)
                         if round(100 * n / attempts) > 0]
            networks = [_esc(name) for (_, name), _ in by_network.most_common(3)]
            out.append(", ".join(countries) + (f". Busiest networks: {', '.join(networks)}." if networks else "."))
            scanners = Counter()
            for address, n in sources.items():
                if address in info and info[address][0] in SCANNER_ASNS:
                    scanners[SCANNER_ASNS[info[address][0]]] += n
            if scanners:
                who.append(f"Research scanners ({', '.join(_esc(name) for name, _ in scanners.most_common())}): "
                           f"{max(1, round(100 * sum(scanners.values()) / attempts))}%.")
        else:
            out.append("Country and network lookup unavailable this week.")
        mirai = set().union(*(counts["category_sources"].get(label, set()) for label in MIRAI_LABELS))
        if mirai:
            who.append(f"Mirai-type pattern: {len(mirai):,} addresses tried telnet 23/2323 or the recorder port "
                       "34567, the way Mirai-type botnets spread.")
    out += ["", "<b>Who</b>"] + who + ["Rest: unattributed."]

    if attempts:
        rows = [(address, f"{n:,}") + ((info.get(address, (0, "??"))[1],) if info is not None else ())
                for address, n in sources.most_common(4)]
        out += ["", "<b>Busiest addresses</b>", _pre(rows)]

    added, removed = feed
    out += ["", f"<b>Feed:</b> {added or 'none'} added, {removed or 'none'} removed."]
    check = f"<b>Checks:</b> {runs['finished']} of {max(7, runs['started'])} daily checks finished"
    if runs["stops"]:
        check += f", {len(runs['stops'])} of them stopped early ({', '.join(sorted(set(runs['stops'])))})"
    if runs["running"]:
        check += ", one still running"
    check += "."
    if runs["failed_lookups"]:
        check += f" {spark_brief._count(runs['failed_lookups'], 'single lookup')} failed."
    out += ["", check]
    if counts["missing"]:
        names = ", ".join(f"{WEEKDAYS[d.weekday()]} {d.day} {MONTHS[d.month - 1][:3]}" for d in counts["missing"])
        out += ["", f"No capture for {names}: the receiver was down."]
    return "\n".join(out)


def _say(text, stream=None):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}", file=stream or sys.stdout)


def build(args, today, now):
    first, last = week(today)
    counts = count_blocks(args.dir, first, last)
    info = None
    if counts["attempts"]:
        try:
            info = whois(list(counts["sources"])) or None
        except OSError:
            info = None
    start, end = datetime.combine(first, time()), datetime.combine(last + timedelta(days=1), time())
    try:
        log_text = Path(args.daily_log).read_text(encoding="utf-8", errors="replace")
    except OSError:
        log_text = ""
    return render(first, last, alert_counts(Path(args.dir) / spark_logs.ALERTS_NAME, start, end), counts, info,
                  feed_changes(args.feed, start, end), checks(log_text, now - timedelta(days=7), now))


def main(argv=None):
    parser = argparse.ArgumentParser(description="The Sunday report on every inbound attempt the gateway blocked.")
    parser.add_argument("--send", action="store_true", help="post the report to Telegram instead of only printing it")
    parser.add_argument("--dir", type=Path, default=spark_logs.DEFAULT_DIR, help="syslog capture directory")
    parser.add_argument("--feed", type=Path, default=vt_check.FEED, help="the feed CSV")
    parser.add_argument("--daily-log", type=Path, default=DEFAULT_DAILY_LOG, help="the daily check's log")
    parser.add_argument("--today", type=date.fromisoformat, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    _say("Weekly report starting")
    today = args.today or date.today()
    now = datetime.now() if args.today is None else datetime.combine(today, time(23, 59, 59))
    try:
        message = build(args, today, now)
    except Exception as e:  # report it to the owner; the log has the traceback
        traceback.print_exc()
        try:
            bot = telegram_api.from_keychain() if args.send else None
            if bot is not None:
                bot.send_message(f"Weekly report failed: {type(e).__name__}; see weekly-report.log")
        except Exception:  # best effort
            pass
        return 1
    try:
        telegram = telegram_api.from_keychain() if args.send else None
        if telegram is not None:
            telegram.send_message(message, parse_mode="HTML")
    except (telegram_api.TelegramError, OSError) as e:
        print(message)
        print(f"error: the report was not sent: {e}", file=sys.stderr)
        return 1
    if telegram is None:
        if args.send:
            print("no Telegram bot token and chat id in the Keychain; printing the report instead", file=sys.stderr)
        print(message)
        return 0
    _say("Weekly report sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
