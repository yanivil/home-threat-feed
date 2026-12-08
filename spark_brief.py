#!/usr/bin/env python3
"""Compose the morning brief: one plain-text message, sent only when something got through the
gateway or the system needs attention. A morning on which nothing did prints `Nothing got through;
no brief sent.` and sends nothing.

    python3 spark_brief.py                        # print yesterday's brief (or the quiet line)
    python3 spark_brief.py --date 2026-10-28      # the brief for that day
    python3 spark_brief.py --send --run-log LOG   # what daily_check.sh runs: post it to Telegram
    python3 spark_brief.py --send --notice TEXT   # daily_check.sh's one-line notice when it fails early

Reads the daily check's output (--run-log: its outbound hits, the lookups it used, the lines that say
something went wrong and the exception of each traceback), the feed (for the next re-check) and, to
tell a receiver that was down from a quiet day, whether the day's capture exists. A brief is a title,
one line per device that reached an indicator the engines flag (`Got through` when the check added it
to the feed, `Possibly bad` when it only reported it), the errors and a footer. An error calls for a
brief unless it is a single failed lookup. --send posts the brief with the bot in the Keychain
(telegram_api), then one attacker-context note per indicator that was added; without --send, or
without a bot token, the brief is printed.

A delivered brief (sent, or printed for want of a token, with --send) and a quiet morning record the
feed's commit in syslog/last-brief.json. Exit status: 0 the brief went out, was printed or was not
needed, 1 it did not go out, 2 it went out but a note did not.
"""

import argparse
import json
import re
import subprocess
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import spark_logs
import telegram_api
import vt_check

LOOKUPS_QUOTA = 500  # the free VirusTotal key's lookups a day
MARKER_NAME = "last-brief.json"  # in the capture directory, beside checked.json
BLADE_NAMES = {"Anti Malware": "Anti-Malware", "Anti Virus": "Anti-Virus"}
ADDED_RE = re.compile(r"(\S+): added \(([^)]*)\)$")
HIT_RE = re.compile(r"OUTBOUND HIT  (\S+)  \((.*?)\)  reached by (.*?)  (added|reported)$")
LOOKUPS_RE = re.compile(r"Added to the feed: (\d+)  clean: (\d+)  unknown to the service: (\d+)")
# What the run log says when something went wrong: vt_check.run prints "<x>: error (HTTP ...)",
# "<x>: quota (... - stopping)" and "<x>: unreachable (timed out)" (no answer from the service);
# spark_logs.py "Lookup quota reached; ..." on a quota stop and "The reputation service did not
# answer; ..." when three unanswered lookups in a row ended the check; and, through argparse,
# "spark_logs.py: error: ..." when it could not start (no VirusTotal key).
PROBLEMS = ("ERROR", ": error (", ": quota ", ": unreachable (", "Lookup quota reached",
            "The reputation service did not answer", ": error: ")
TRACEBACK = "Traceback (most recent call last):"
LOOKUP_ERROR_RE = re.compile(r"\S+: (error|quota|unreachable) \((.*)\)$")  # one failed lookup, as vt_check.run prints it
ERROR_LINES = 5  # the brief lists this many error lines, then counts the rest
QUIET = "Nothing got through; no brief sent."


def capture_path(directory, day):
    return Path(directory) / f"spark-{day:%Y-%m-%d}.log"


def parse_run_log(text):
    """What the daily check's output says: `added` as (indicator, ratio), `outbound_hits` as
    (indicator, ratio, devices, verdict: "added" or "reported"), `lookups` used (added, clean and unknown to the service) and the
    `errors`: the lines that say something went wrong (PROBLEMS) and the last line, the exception,
    of each traceback."""
    run = {"added": [], "outbound_hits": [], "lookups": 0, "errors": []}
    in_traceback = False
    for line in text.splitlines():
        if in_traceback:
            if line.strip() and not line[0].isspace():  # the frames are indented; the exception is not
                run["errors"].append(line)
                in_traceback = False
            continue
        if line.startswith(TRACEBACK):
            in_traceback = True
            continue
        added, hit, totals = ADDED_RE.match(line), HIT_RE.match(line), LOOKUPS_RE.match(line)
        if added:
            run["added"].append(added.groups())
        elif hit:
            run["outbound_hits"].append((hit.group(1), hit.group(2), hit.group(3).split(", "), hit.group(4)))
        elif totals:
            run["lookups"] = sum(int(n) for n in totals.groups())
        if any(problem in line for problem in PROBLEMS):
            run["errors"].append(line)
    return run


def _fields(line):
    """The seven fields of a feed row; None for the header, comments and malformed lines."""
    fields = line.split(",")
    return None if line.startswith("#") or len(fields) != 7 else fields


def origin(comment):
    if "Spark syslog" in comment:
        return "logs"
    if comment.startswith("News"):
        return "news"
    if "sent from Telegram" in comment or "added unchecked" in comment:
        return "hand"
    return "other"


def next_recheck(feed_text, today):
    """The earliest day a row of the feed comes up for re-verification (vt_check.row_due), or
    `today` when one is already overdue; None when no row has a due date."""
    dues = [vt_check.row_due(fields[2], fields[6]) for fields in map(_fields, feed_text.splitlines()) if fields]
    dues = [due for due in dues if due]
    return max(min(dues), today) if dues else None


def _engines(ratio):
    """14 from the check's 'IP 14/94 malicious': how many engines flag the indicator."""
    found = spark_logs.RATIO_RE.search(ratio)
    return found.group(1) if found else ratio


def _count(n, noun):
    return f"{n:,} {noun}" + ("" if n == 1 else "s")


def _error_lines(errors):
    """The error lines as the brief lists them: lookups that failed with the same status and detail
    become one line, at the place of the first (a VirusTotal outage fails every lookup of a run);
    every other line stays as it is."""
    groups = {}  # (status, detail) of a failed lookup, else the line's position -> [first line, count]
    for position, line in enumerate(errors):
        failed = LOOKUP_ERROR_RE.match(line)
        key = failed.groups() if failed else position
        if key in groups:
            groups[key][1] += 1
        else:
            groups[key] = [line, 1]
    return [line if count == 1 else f"{count:,} lookups: {key[0]} ({key[1]})" for key, (line, count) in groups.items()]


def alarms(run):
    """The error lines of `run` that call for a message: every one but a lone failed lookup
    (LOOKUP_ERROR_RE), which the next day's check retries. More than one failed lookup (status
    error or unreachable) is an alarm, and all of them count. A quota stop alarms through its own
    line."""
    def failed_status(line):
        found = LOOKUP_ERROR_RE.match(line)
        return found.group(1) if found else None

    several = sum(failed_status(line) in ("error", "unreachable") for line in run["errors"]) > 1
    return [line for line in run["errors"]
            if failed_status(line) is None or (several and failed_status(line) != "quota")]


def render(day, run, next_due, lookups_quota=LOOKUPS_QUOTA):
    """The brief for `day` as plain text: the title, a line for each device that reached an outbound
    hit, the errors and the footer."""
    lines = [f"Spark brief — {day:%a} {day.isoformat()}", ""]
    for indicator, ratio, devices, verdict in run["outbound_hits"]:
        for device in devices:
            if verdict == "added":
                lines.append(f"Got through: {device} reached {indicator} ({_engines(ratio)} engines flag it). "
                             "Added to the feed; the gateway blocks it from its next fetch, within 30 minutes. "
                             "Check that device.")
            else:
                lines.append(f"Possibly bad: {device} reached {indicator} ({_engines(ratio)} engines flag it). "
                             "Not added. Check that device if the name is unfamiliar.")
    if run["errors"]:
        shown = _error_lines(run["errors"])
        lines += ["ERRORS"] + [f"  {line}" for line in shown[:ERROR_LINES]]
        if len(shown) > ERROR_LINES:
            lines.append(f"  … {len(shown) - ERROR_LINES:,} more")
    footer = [f"Lookups: {run['lookups']} of {lookups_quota:,}"]
    if next_due:
        footer.append(f"next re-check {next_due.isoformat()}")
    footer.append(_count(len(run["errors"]), "error") if run["errors"] else "no errors")
    return "\n".join(lines + [" · ".join(footer)])


def compose(day, capture_dir, feed_path, run_log_text, today):
    """The brief for `day`, written on the morning of `today`, from the daily check's output and the
    feed; None when nothing got through and nothing needs attention. A day with no capture is an
    error that says so: all quiet and a receiver that was down must not look alike."""
    run = parse_run_log(run_log_text)
    capture = spark_logs._open_capture(capture_path(capture_dir, day))
    if capture is None:  # first: a receiver that was down is the brief's key health signal
        run["errors"].insert(0, f"no syslog capture for {day.isoformat()}")
    else:
        capture.close()
    if not run["outbound_hits"] and not alarms(run):
        return None
    return render(day, run, next_recheck(Path(feed_path).read_text(), today))


def _git(directory, *args):
    """git's output in `directory`; None when git fails or is not there."""
    try:
        proc = subprocess.run(["git", *args], cwd=directory, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def head_commit(feed_path):
    """The commit the feed's repository is at; None outside a repository."""
    return (_git(Path(feed_path).parent, "rev-parse", "HEAD") or "").strip() or None


def record_delivery(path, commit):
    """Note in the marker that a brief covering the feed up to `commit` was delivered."""
    if commit is None:
        return
    marker = {"commit": commit, "delivered": datetime.now().isoformat(timespec="seconds")}
    try:
        Path(path).write_text(json.dumps(marker, indent=1) + "\n")
    except OSError as e:
        print(f"warning: could not record the brief in {path}: {e}", file=sys.stderr)


def send_notes(telegram, indicators, capture_dir, day):
    """Send the attacker-context note of each indicator as a message of its own. Returns 0, or 2 when
    a note (or the module that writes them) failed: the brief itself is out by then. A note that
    fails does not stop the next."""
    if not indicators:
        return 0
    try:
        import attacker_context  # only a sent brief needs it, and it brings the network clients with it
    except ImportError as e:
        print(f"error: no attacker notes: {e}", file=sys.stderr)
        return 2
    status = 0
    for indicator in indicators:
        try:
            note = attacker_context.note(indicator, capture_dir, day.isoformat())
            if note:
                telegram.send_message(note)
        except (telegram_api.TelegramError, OSError) as e:
            print(f"error: the note on {indicator} was not sent: {e}", file=sys.stderr)
            status = 2
    return status


def send_notice(text, send):
    """--notice: `text` alone, posted with the bot in the Keychain under --send, else (or without a bot)
    printed. 0 when it went out or was printed, 1 when Telegram did not take it."""
    try:
        telegram = telegram_api.from_keychain() if send else None
    except telegram_api.TelegramError as e:  # a chat id that is not a number; the message never carries it
        telegram, problem = None, e
    else:
        problem = None
    if telegram is not None:
        try:
            telegram.send_message(text)
        except (telegram_api.TelegramError, OSError) as e:
            problem = e
        else:
            print("Notice sent to Telegram")
            return 0
    print(text)
    if problem:
        print(f"error: the notice was not sent: {problem}", file=sys.stderr)
        return 1
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compose the morning brief on the Spark's attack attempts and the feed.")
    parser.add_argument("--date", type=date.fromisoformat, metavar="YYYY-MM-DD",
                        help="the day to report (default yesterday); the brief is taken to be written the morning after")
    parser.add_argument("--run-log", type=Path, help="the daily check's output: outbound hits, lookups, errors")
    parser.add_argument("--send", action="store_true",
                        help="post the brief to Telegram, then a note per indicator added, instead of printing it; "
                             f"the delivery is recorded in {MARKER_NAME}")
    parser.add_argument("--dir", type=Path, default=spark_logs.DEFAULT_DIR, help="syslog capture directory")
    parser.add_argument("--feed", type=Path, default=vt_check.FEED, help="the feed CSV")
    parser.add_argument("--notice", metavar="TEXT",
                        help="send (with --send) or print TEXT alone instead of a brief: the daily check's "
                             "word when it failed before it had a run to brief on")
    args = parser.parse_args(argv)
    if args.notice is not None:
        return send_notice(args.notice, args.send)

    day = args.date or date.today() - timedelta(days=1)
    run_log = args.run_log.read_text() if args.run_log else ""
    marker, head = args.dir / MARKER_NAME, head_commit(args.feed)
    brief = compose(day, args.dir, args.feed, run_log, day + timedelta(days=1))
    if brief is None:
        print(QUIET)
        record_delivery(marker, head)
        return 0
    try:
        telegram = telegram_api.from_keychain() if args.send else None
    except telegram_api.TelegramError as e:  # a chat id that is not a number; the message never carries it
        print(brief)
        print(f"error: the brief was not sent: {e}", file=sys.stderr)
        return 1
    if telegram is None:
        if args.send:
            print("no Telegram bot token and chat id in the Keychain; printing the brief instead", file=sys.stderr)
        print(brief)
        if args.send:
            record_delivery(marker, head)
        return 0

    try:
        telegram.send_message(brief)
    except (telegram_api.TelegramError, OSError) as e:
        print(brief)
        print(f"error: the brief was not sent: {e}", file=sys.stderr)
        return 1
    print("Brief sent to Telegram")
    record_delivery(marker, head)
    return send_notes(telegram, [indicator for indicator, _, _, verdict in parse_run_log(run_log)["outbound_hits"] if verdict == "added"], args.dir, day)


if __name__ == "__main__":
    sys.exit(main())
