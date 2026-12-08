"""spark_brief.py: the morning brief, composed from the previous day's capture, the daily run's
log and the feed, and posted to Telegram (or printed when there is no bot token)."""

import contextlib
import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import traceback
import types
import unittest
import urllib.error
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import spark_brief
import spark_logs
import telegram_api
import vt_check
from tests.test_spark_logs import INBOUND_DROP, INBOUND_PREVENT, OUTBOUND_DOMAIN, OUTBOUND_IP_ONLY, OUTBOUND_URL
from tests.test_vt_check import HEADER, FakeVT, aged, cli_env, vt_error, vt_object

REPO = Path(__file__).resolve().parent.parent
DAY = date(2026, 10, 28)  # a Wednesday: the day the brief reports, sent on the morning of the 29th
TODAY = date(2026, 10, 29)
HEAVY, LIGHT, NEW = "93.152.221.36", "109.205.211.205", "47.79.34.208"
FEED = HEADER + (f"confirmed-ip-0a1b2c3d4e,{HEAVY},IP,high,high,AB,"
                 "Inbound probe of WAN - Spark syslog 2026-09-01 - confirmed 2026-09-01\n")
RUN_LOG = """2026-10-29 07:30:01 Daily check starting: last 2 day(s)
47.79.34.208: added (IP 11/94 malicious)
118.69.26.133: clean (IP 1/94 malicious)
OUTBOUND HIT  c2.example.net  (Domain 9/94 malicious)  reached by 192.168.2.121  added
Added to the feed: 1  clean: 1  unknown to the service: 0  left for another day: 0
"""


def drop(src, action="drop"):
    return INBOUND_DROP.replace(LIGHT, src).replace('Action="drop"', f'Action="{action}"')


# Eight entries: three drops from two External sources and one reject from the first, one
# Threat Prevention row, three accepts.
CAPTURE = [drop(HEAVY), drop(HEAVY), drop(LIGHT), drop(HEAVY, "reject"), INBOUND_PREVENT,
           OUTBOUND_DOMAIN, OUTBOUND_IP_ONLY, INBOUND_DROP.replace('Action="drop"', 'Action="accept"')]


def lookup_errors(count, code="ServiceUnavailable", status=503):
    """The lines vt_check.run prints when VirusTotal fails `count` lookups in a row."""
    names = [f"host{i}.example.net" for i in range(count)]
    fake = FakeVT({f"/domains/{name}": vt_error(status, code) for name in names})
    lines = []
    with tempfile.TemporaryDirectory() as tmp:
        feed = Path(tmp, "feed.csv")
        feed.write_text(HEADER)
        vt_check.run(names, feed, fake, delay=0, sleep=lambda seconds: None, out=lines.append)
    return lines


def check_output(responses):
    """What `spark_logs.py --check` prints for the daily run's $run_log, against a VirusTotal that
    answers `responses` (a dict of API paths, or a fetch of its own): one outbound name and one inbound
    source to look up. A crash adds its traceback after the output, as the script's 2>&1 does."""
    out = io.StringIO()
    fetch = responses if callable(responses) else FakeVT(responses)
    with tempfile.TemporaryDirectory() as tmp:
        write_capture(tmp, date(2026, 10, 20), [OUTBOUND_URL] + [INBOUND_DROP] * 5)
        feed = Path(tmp, "feed.csv")
        feed.write_text(HEADER)
        with patch.object(vt_check, "make_fetch", return_value=fetch), \
                patch.object(vt_check, "QUOTA_WAIT", 0), patch.object(vt_check, "RETRY_WAIT", 0), \
                patch.dict(os.environ, cli_env("k"), clear=True), contextlib.redirect_stdout(out):
            try:
                spark_logs.main(["--dir", tmp, "--check", "--today", "2026-10-20", "--feed", str(feed), "--delay", "0"])
            except Exception:
                out.write(traceback.format_exc())
    return out.getvalue()


GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
           "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com"}


def git(repo, *args, when=None):
    env = dict(GIT_ENV)
    if when:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = when
    return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True).stdout


def commit_feed(repo, text, when=None):
    """Write the feed in the repository at `repo` and commit it; the new HEAD."""
    Path(repo, "spark-ioc-feed.csv").write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "feed", when=when)
    return git(repo, "rev-parse", "HEAD").strip()


def write_capture(directory, day, lines, gz=False):
    path = Path(directory) / f"spark-{day:%Y-%m-%d}.log"
    text = "\n".join(lines) + "\n"
    if gz:
        path = path.with_name(path.name + ".gz")
        path.write_bytes(gzip.compress(text.encode()))
    else:
        path.write_text(text)
    return path




class ParseRunLogTest(unittest.TestCase):
    def test_run_log_yields_added_hits_lookups_and_errors(self):
        run = spark_brief.parse_run_log(RUN_LOG)

        self.assertEqual(run["added"], [(NEW, "IP 11/94 malicious")])
        self.assertEqual(run["outbound_hits"], [("c2.example.net", "Domain 9/94 malicious", ["192.168.2.121"], "added")])
        self.assertEqual((run["lookups"], run["errors"]), (2, []))

    def test_an_outbound_hit_lists_every_device(self):
        run = spark_brief.parse_run_log("OUTBOUND HIT  198.51.100.9  (IP 7/94 malicious)  "
                                        "reached by 10.0.0.1, 10.0.0.2  reported\n")

        self.assertEqual(run["outbound_hits"], [("198.51.100.9", "IP 7/94 malicious", ["10.0.0.1", "10.0.0.2"], "reported")])

    def test_lookups_are_added_plus_clean_plus_unknown_to_virustotal(self):
        run = spark_brief.parse_run_log("Added to the feed: 2  clean: 5  unknown to the service: 3  left for another day: 9\n")

        self.assertEqual(run["lookups"], 10)

    def test_outbound_dry_run_lines_and_other_statuses_are_not_added_rows(self):
        run = spark_brief.parse_run_log(
            "c2.example.net: would-add (Domain 9/94 malicious -> confirmed-domain-1,c2.example.net,Domain,...)\n"
            "198.51.100.5: not-found (the service has no record)\n"
            "198.51.100.6: in-feed\n"
            "198.51.100.7: added (IP 7/94 malicious)\n")

        self.assertEqual(run["added"], [("198.51.100.7", "IP 7/94 malicious")])

    def test_error_lines_are_kept_whole(self):
        run = spark_brief.parse_run_log("ok\n2026-10-29 07:31:00 ERROR: git push failed\nERROR VT refused the key\n")

        self.assertEqual(run["errors"], ["2026-10-29 07:31:00 ERROR: git push failed", "ERROR VT refused the key"])

    def test_a_quota_stop_reads_as_errors_in_the_producers_own_words(self):
        log = check_output({"/ip_addresses/109.205.211.205": vt_error(500, "InternalError"),
                            "/domains/evil.example": vt_error(429, "QuotaExceededError")})

        self.assertEqual(spark_brief.parse_run_log(log)["errors"], [
            "109.205.211.205: error (HTTP 500 InternalError)",
            "evil.example: quota (QuotaExceededError - stopping)",
            "Lookup quota reached; rerun tomorrow for the rest.",
        ])

    def test_a_service_that_does_not_answer_reads_as_errors_in_the_producers_own_words(self):
        def fetch(path):
            raise urllib.error.URLError("timed out")

        log = check_output(fetch)

        self.assertNotIn("Traceback", log)
        self.assertEqual(spark_brief.parse_run_log(log)["errors"], [
            "109.205.211.205: unreachable (timed out)",
            "evil.example: unreachable (timed out)",
        ])

    def test_unreachable_lookups_are_grouped_and_the_stop_line_listed(self):
        errors = spark_brief.parse_run_log(
            "185.1.2.1: unreachable (timed out)\n185.1.2.2: unreachable (timed out)\n185.1.2.3: unreachable (timed out)\n"
            "185.1.2.4: unchecked\n"
            "Added to the feed: 0  clean: 0  unknown to the service: 0  left for another day: 0  did not answer: 3\n"
            "The reputation service did not answer; rerun tomorrow for the rest.\n")["errors"]

        self.assertEqual(spark_brief._error_lines(errors), [
            "3 lookups: unreachable (timed out)",
            "The reputation service did not answer; rerun tomorrow for the rest.",
        ])

    def test_a_crash_reads_as_its_exception_line(self):
        log = check_output({"/domains/evil.example": vt_error(401, "WrongCredentialsError")})

        self.assertIn("Traceback (most recent call last):", log)
        self.assertEqual(spark_brief.parse_run_log(log)["errors"],
                         ["vt_check.VTError: The reputation service refused the API key: HTTP 401 WrongCredentialsError"])

    def test_a_chained_crash_gives_each_exception_once(self):
        try:
            try:
                raise KeyError("a")
            except KeyError:
                raise RuntimeError("ERROR in b")
        except RuntimeError:
            log = "ok\n" + traceback.format_exc()

        self.assertEqual(spark_brief.parse_run_log(log)["errors"], ["KeyError: 'a'", "RuntimeError: ERROR in b"])

    def test_a_run_that_could_not_start_reads_as_its_error(self):
        # spark_logs.py without a VirusTotal key: argparse's "error:" line and exit 2, no lookup at all.
        text = ("usage: spark_logs.py [-h] [--dir DIR] [--days DAYS] [--check]\n"
                "spark_logs.py: error: set the VT_API_KEY environment variable to your reputation-service API key\n")

        self.assertEqual(spark_brief.parse_run_log(text)["errors"],
                         ["spark_logs.py: error: set the VT_API_KEY environment variable to your reputation-service API key"])

    def test_an_ordinary_run_has_no_errors(self):
        log = check_output({"/domains/evil.example": vt_object("domain", "evil.example", malicious=0)})

        self.assertIn("evil.example: clean", log)
        self.assertIn("109.205.211.205: not-found", log)
        self.assertEqual(spark_brief.parse_run_log(log)["errors"], [])

    def test_an_empty_log_yields_nothing(self):
        self.assertEqual(spark_brief.parse_run_log(""),
                         {"added": [], "outbound_hits": [], "lookups": 0, "errors": []})



class NextRecheckTest(unittest.TestCase):
    TODAY = date.fromisoformat("2026-10-19")

    def test_next_recheck_is_the_earliest_due_date(self):
        feed = (HEADER
                + f"confirmed-ip-1,203.0.113.7,IP,medium,high,AB,confirmed {aged(50)}\n"
                + f"confirmed-domain-1,evil.com,Domain,high,high,AB,APT28 - confirmed {aged(100)}\n")

        self.assertEqual(spark_brief.next_recheck(feed, self.TODAY), self.TODAY + timedelta(days=10))

    def test_a_feed_without_dated_rows_has_no_next_recheck(self):
        feed = HEADER + "x,198.51.100.1,IP,high,high,AB,Modat\n" + f"h,{'a' * 64},SHA256,high,high,AV,confirmed {aged(500)}\n"

        self.assertIsNone(spark_brief.next_recheck(feed, self.TODAY))
        self.assertIsNone(spark_brief.next_recheck("", self.TODAY))

    def test_rows_already_overdue_are_due_today(self):
        feed = HEADER + f"confirmed-ip-1,203.0.113.7,IP,medium,high,AB,confirmed {aged(90)}\n"

        self.assertEqual(spark_brief.next_recheck(feed, self.TODAY), self.TODAY)

    def test_comments_and_short_lines_are_skipped(self):
        feed = HEADER + f"# confirmed {aged(90)}\nshort,line\n" + f"x,1.2.3.4,IP,high,high,AB,confirmed {aged(40)}\n"

        self.assertEqual(spark_brief.next_recheck(feed, self.TODAY), self.TODAY + timedelta(days=20))



HIT_ADDED = "OUTBOUND HIT  c2.example.net  (Domain 9/94 malicious)  reached by 192.168.2.121, 192.168.2.122  added"
HIT_REPORTED = "OUTBOUND HIT  198.51.100.9  (IP 3/94 malicious)  reached by 10.0.0.1  reported"
LONE_TOTALS = "Added to the feed: 0  clean: 3  unknown to the service: 0  left for another day: 0\n"


class AlarmsTest(unittest.TestCase):
    def alarms(self, text):
        return spark_brief.alarms(spark_brief.parse_run_log(text))

    def test_a_single_failed_lookup_is_no_alarm(self):
        for line in ("x.example: error (HTTP 500 )", "x.example: quota (QuotaExceededError - stopping)",
                     "x.example: unreachable (timed out)"):
            with self.subTest(line=line):
                self.assertEqual(self.alarms(line + "\n"), [])

    def test_more_than_one_failed_lookup_is_an_alarm(self):
        for status in ("error (HTTP 500 )", "unreachable (timed out)"):
            with self.subTest(status=status):
                lines = [f"x.example: {status}", f"y.example: {status}"]

                self.assertEqual(self.alarms("\n".join(lines) + "\n"), lines)

    def test_every_other_error_is_an_alarm(self):
        for line in ("2026-10-29 07:31:00 ERROR: git push failed", "Lookup quota reached; rerun tomorrow for the rest.",
                     "The reputation service did not answer; rerun tomorrow for the rest.",
                     "spark_logs.py: error: set the VT_API_KEY environment variable"):
            with self.subTest(line=line):
                self.assertEqual(self.alarms(line + "\n"), [line])

    def test_a_crash_is_an_alarm_by_its_exception_line(self):
        log = "ok\nTraceback (most recent call last):\n  File \"x.py\", line 1, in f\nKeyError: 'a'\n"

        self.assertEqual(self.alarms(log), ["KeyError: 'a'"])


class RenderTest(unittest.TestCase):
    def run_of(self, *lines):
        return spark_brief.parse_run_log("\n".join(lines) + "\n")

    def test_an_added_hit_reads_got_through_once_per_device(self):
        text = spark_brief.render(DAY, self.run_of(HIT_ADDED, LONE_TOTALS.strip()), None)

        self.assertEqual(text, "\n".join([
            "Spark brief — Wed 2026-10-28",
            "",
            "Got through: 192.168.2.121 reached c2.example.net (9 engines flag it). Added to the feed; "
            "the gateway blocks it from its next fetch, within 30 minutes. Check that device.",
            "Got through: 192.168.2.122 reached c2.example.net (9 engines flag it). Added to the feed; "
            "the gateway blocks it from its next fetch, within 30 minutes. Check that device.",
            "Lookups: 3 of 500 · no errors",
        ]))

    def test_a_reported_hit_reads_possibly_bad(self):
        text = spark_brief.render(DAY, self.run_of(HIT_REPORTED), date(2026, 12, 18))

        self.assertIn("\nPossibly bad: 10.0.0.1 reached 198.51.100.9 (3 engines flag it). Not added. "
                      "Check that device if the name is unfamiliar.\n", text)
        self.assertNotIn("Got through", text)
        self.assertTrue(text.endswith("Lookups: 0 of 500 · next re-check 2026-12-18 · no errors"), text)

    def test_the_brief_holds_no_attack_sections(self):
        run = self.run_of(RUN_LOG, "ERROR: git push failed")

        text = spark_brief.render(DAY, run, None)

        for gone in ("SENT TO BLOCK", "OUTBOUND HIT", "THREAT PREVENTION", "TOP PROBING", "INDICATORS ENTERED",
                     "Probes dropped", "System log"):
            self.assertNotIn(gone, text)

    def test_errors_are_listed_and_counted_in_the_footer(self):
        run = self.run_of("2026-10-29 07:31:00 ERROR: git push failed", "ERROR: VT refused the key")

        text = spark_brief.render(DAY, run, date(2026, 12, 18))

        self.assertIn("ERRORS\n  2026-10-29 07:31:00 ERROR: git push failed\n  ERROR: VT refused the key\n", text)
        self.assertTrue(text.endswith("Lookups: 0 of 500 · next re-check 2026-12-18 · 2 errors"), text)

    def errors_section(self, lines):
        text = spark_brief.render(DAY, spark_brief.parse_run_log("\n".join(lines)), None)
        return text.split("ERRORS\n")[1].rsplit("\n", 1)[0].splitlines(), text

    def test_a_virustotal_outage_stays_one_message(self):
        lines = lookup_errors(400)
        self.assertEqual(lines[0], "host0.example.net: error (HTTP 503 ServiceUnavailable)")

        section, text = self.errors_section(lines)

        self.assertEqual(section, ["  400 lookups: error (HTTP 503 ServiceUnavailable)"])
        self.assertTrue(text.endswith("· 400 errors"), "the footer still counts every failure")
        self.assertLess(len(text), telegram_api.MESSAGE_LIMIT)

    def test_a_single_lookup_error_keeps_its_original_line(self):
        section, _ = self.errors_section(lookup_errors(1))

        self.assertEqual(section, ["  host0.example.net: error (HTTP 503 ServiceUnavailable)"])

    def test_lookup_errors_merge_by_status_and_detail_at_the_place_of_the_first(self):
        mixed = ["ERROR: git push failed", *lookup_errors(2), "other.example.net: error (HTTP 400 BadRequestError)",
                 "198.51.100.5: quota (QuotaExceededError - stopping)", "Lookup quota reached; rerun tomorrow for the rest."]

        section, _ = self.errors_section(mixed)

        self.assertEqual(section, [
            "  ERROR: git push failed",
            "  2 lookups: error (HTTP 503 ServiceUnavailable)",
            "  other.example.net: error (HTTP 400 BadRequestError)",
            "  198.51.100.5: quota (QuotaExceededError - stopping)",
            "  Lookup quota reached; rerun tomorrow for the rest.",
        ])

    def test_at_most_five_error_lines_are_shown_and_the_rest_are_counted(self):
        seven = [f"ERROR: failure {n}" for n in range(1, 8)]

        section, text = self.errors_section(seven)

        self.assertEqual(section, [f"  ERROR: failure {n}" for n in range(1, 6)] + ["  … 2 more"])
        self.assertTrue(text.endswith("· 7 errors"), text)

    def test_five_error_lines_are_all_shown(self):
        section, _ = self.errors_section([f"ERROR: failure {n}" for n in range(1, 6)])

        self.assertEqual(section, [f"  ERROR: failure {n}" for n in range(1, 6)])

    def test_the_lookup_quota_is_a_parameter(self):
        text = spark_brief.render(DAY, spark_brief.parse_run_log(RUN_LOG), None, lookups_quota=1000)

        self.assertIn("Lookups: 2 of 1,000", text)


class ComposeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.feed = self.dir / "spark-ioc-feed.csv"
        self.feed.write_text(FEED)

    def compose(self, run_log=RUN_LOG):
        return spark_brief.compose(DAY, self.dir, self.feed, run_log, TODAY)

    def test_an_added_hit_makes_a_brief_from_the_run_log_and_the_feed(self):
        write_capture(self.dir, DAY, CAPTURE)

        text = self.compose()

        self.assertEqual(text.splitlines()[0], "Spark brief — Wed 2026-10-28")
        self.assertIn("Got through: 192.168.2.121 reached c2.example.net (9 engines flag it). Added to the feed; ", text)
        self.assertIn("Lookups: 2 of 500 · next re-check 2026-10-31 · no errors", text)  # the feed's IP: 2026-09-01 + 60 days

    def test_a_quiet_run_with_a_capture_composes_nothing(self):
        write_capture(self.dir, DAY, CAPTURE, gz=True)

        self.assertIsNone(self.compose(LONE_TOTALS))
        self.assertIsNone(self.compose(""))

    def test_a_single_failed_lookup_sends_nothing(self):
        write_capture(self.dir, DAY, CAPTURE)

        self.assertIsNone(self.compose("x.example: error (HTTP 500 )\n" + LONE_TOTALS))

    def test_two_failed_lookups_send_the_brief(self):
        write_capture(self.dir, DAY, CAPTURE)

        text = self.compose("x.example: error (HTTP 500 )\ny.example: error (HTTP 500 )\n" + LONE_TOTALS)

        self.assertIn("ERRORS\n  2 lookups: error (HTTP 500 )\n", text)

    def test_each_alarm_sends_the_brief(self):
        write_capture(self.dir, DAY, CAPTURE)
        for line in ("2026-10-29 07:31:00 ERROR: git push failed; the commit stays local",
                     "Lookup quota reached; rerun tomorrow for the rest.",
                     "The reputation service did not answer; rerun tomorrow for the rest.",
                     "ValueError: a crash"):
            with self.subTest(line=line):
                run_log = "Traceback (most recent call last):\n  File \"x\", line 1, in f\n" + line + "\n" \
                    if line.startswith("ValueError") else line + "\n"

                text = self.compose(run_log)

                self.assertIn(f"ERRORS\n  {line}\n", text)

    def test_a_missing_capture_sends_the_brief_and_says_so(self):
        text = self.compose(LONE_TOTALS)

        self.assertIn("ERRORS\n  no syslog capture for 2026-10-28\n", text)
        self.assertTrue(text.endswith("· 1 error"), text)

    def test_a_missing_capture_is_the_first_error_whatever_the_run_said(self):
        # A receiver that was down is the brief's key health signal: it must not fall under "… N more".
        run_log = "".join(f"ERROR: problem {n}\n" for n in range(7))

        text = self.compose(run_log)

        self.assertIn("ERRORS\n  no syslog capture for 2026-10-28\n  ERROR: problem 0\n", text)

    def test_the_capture_is_found_plain_or_gzipped_and_is_not_read(self):
        for gz in (False, True):
            with self.subTest(gz=gz):
                path = write_capture(self.dir, DAY, ["not a syslog line at all"], gz=gz)

                self.assertIsNone(self.compose(LONE_TOTALS))
                path.unlink()

    def test_the_brief_holds_no_attack_sections(self):
        write_capture(self.dir, DAY, CAPTURE)

        text = self.compose()

        for gone in ("SENT TO BLOCK", "TOP PROBING", "THREAT PREVENTION", "INDICATORS ENTERED", "Probes dropped"):
            self.assertNotIn(gone, text)


class HeadCommitTest(unittest.TestCase):
    def test_head_commit_is_the_commit_the_feed_is_at_or_none_outside_a_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            feed = repo / "spark-ioc-feed.csv"
            self.assertIsNone(spark_brief.head_commit(feed))
            git(repo, "init", "-q", "-b", "main")
            head = commit_feed(repo, HEADER)

            self.assertEqual(spark_brief.head_commit(feed), head)


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.feed = self.dir / "spark-ioc-feed.csv"
        self.feed.write_text(FEED)
        self.run_log = self.dir / "run.log"
        self.run_log.write_text(RUN_LOG)
        write_capture(self.dir, DAY, CAPTURE)
        self.args = ["--dir", str(self.dir), "--feed", str(self.feed), "--date", DAY.isoformat(),
                     "--run-log", str(self.run_log)]

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(REPO / "spark_brief.py"), *self.args, *args],
                              capture_output=True, text=True, env=cli_env(), cwd=REPO)

    def test_cli_prints_the_brief_when_no_telegram_token(self):
        for extra in ((), ("--send",)):
            with self.subTest(extra=extra):
                proc = self.run_cli(*extra)

                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(proc.stdout.startswith("Spark brief — Wed 2026-10-28\n"), proc.stdout)
                self.assertIn("Got through: 192.168.2.121 reached c2.example.net (9 engines flag it).", proc.stdout)

    def test_cli_without_a_run_log_on_a_day_with_a_capture_says_nothing_got_through(self):
        self.args = [a for a in self.args if a not in ("--run-log", str(self.run_log))]

        proc = self.run_cli()

        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "Nothing got through; no brief sent.\n")

    def test_cli_defaults_to_yesterdays_capture(self):
        self.args = [a for a in self.args if a not in ("--date", DAY.isoformat())]
        write_capture(self.dir, date.today() - timedelta(days=1), [drop(HEAVY)])

        proc = self.run_cli()

        self.assertIn(f"Spark brief — {date.today() - timedelta(days=1):%a %Y-%m-%d}\n", proc.stdout)
        self.assertNotIn("no syslog capture", proc.stdout)


class SendTest(unittest.TestCase):
    """--send: the brief to Telegram, then an attacker-context note per indicator sent to block."""

    MISSING = object()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        git(self.dir, "init", "-q", "-b", "main")
        self.head = commit_feed(self.dir, FEED)
        (self.dir / "run.log").write_text(RUN_LOG + "OUTBOUND HIT  185.1.2.9  (IP 7/94 malicious)  reached by 192.168.2.123  added\n"
                                          "OUTBOUND HIT  198.51.100.9  (IP 3/94 malicious)  reached by 192.168.2.124  reported\n"
                                          "47.79.34.209: added (IP 7/94 malicious)\n")
        write_capture(self.dir, DAY, CAPTURE)
        self.marker = self.dir / "last-brief.json"
        self.sent, self.notes = [], []
        self.refuse = lambda text: False

    def http(self, url, data=None, headers=None, timeout=60):
        if self.refuse(data["text"]):
            return 400, {"ok": False, "description": "Bad Request: chat not found"}
        self.sent.append(data["text"])
        return 200, {"ok": True, "result": {"message_id": len(self.sent)}}

    def attacker_context(self):
        module = types.ModuleType("attacker_context")

        def note(indicator, capture_dir, today, **kwargs):
            self.notes.append((indicator, Path(capture_dir), today))
            return f"note on {indicator}"

        module.note = note
        return module

    def main(self, telegram=True, context=None, send=True):
        argv = ["--dir", str(self.dir), "--feed", str(self.dir / "spark-ioc-feed.csv"), "--date", DAY.isoformat(),
                "--run-log", str(self.dir / "run.log")] + (["--send"] if send else [])
        bot = telegram_api.Telegram("T", 1, http=self.http) if telegram else None
        module = None if context is self.MISSING else context or self.attacker_context()
        out, err = io.StringIO(), io.StringIO()
        with patch("telegram_api.from_keychain", return_value=bot), \
                patch.dict(sys.modules, {"attacker_context": module}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = spark_brief.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_a_quiet_run_sends_nothing_and_says_so(self):
        (self.dir / "run.log").write_text(LONE_TOTALS)

        for send in (True, False):
            with self.subTest(send=send):
                self.marker.unlink(missing_ok=True)
                code, out, err = self.main(send=send)

                self.assertEqual((code, out, err), (0, "Nothing got through; no brief sent.\n", ""))
                self.assertEqual((self.sent, self.notes), ([], []))
                self.assertEqual(json.loads(self.marker.read_text())["commit"], self.head)

    def test_the_brief_goes_out_first_then_one_note_per_indicator_sent_to_block(self):
        code, out, err = self.main()

        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.sent), 3)
        self.assertTrue(self.sent[0].startswith("Spark brief — Wed 2026-10-28\n"))
        self.assertEqual(self.sent[1:], ["note on c2.example.net", "note on 185.1.2.9"])
        self.assertEqual(self.notes, [("c2.example.net", self.dir, "2026-10-28"), ("185.1.2.9", self.dir, "2026-10-28")])

    def notice(self, text, telegram=True):
        bot = telegram_api.Telegram("T", 1, http=self.http) if telegram else None
        out, err = io.StringIO(), io.StringIO()
        with patch("telegram_api.from_keychain", return_value=bot), \
                patch.dict(sys.modules, {"attacker_context": self.attacker_context()}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = spark_brief.main(["--dir", str(self.dir), "--feed", str(self.dir / "spark-ioc-feed.csv"),
                                     "--send", "--notice", text])
        return code, out.getvalue(), err.getvalue()

    def test_a_notice_goes_out_alone(self):
        # What daily_check.sh sends when it fails before there is a run to brief on.
        code, out, err = self.notice("Daily check failed: git pull failed")

        self.assertEqual(code, 0, err)
        self.assertEqual(self.sent, ["Daily check failed: git pull failed"])
        self.assertEqual(self.notes, [])
        self.assertFalse(self.marker.exists(), "a notice is no brief")
        self.assertEqual(out, "Notice sent to Telegram\n")

    def test_a_notice_without_a_bot_is_printed_and_one_telegram_refuses_says_so(self):
        code, out, err = self.notice("Daily check failed: x", telegram=False)

        self.assertEqual((code, out), (0, "Daily check failed: x\n"))
        self.refuse = lambda text: True
        code, out, err = self.notice("Daily check failed: y")
        self.assertEqual(code, 1)
        self.assertIn("Daily check failed: y", out)
        self.assertIn("error: the notice was not sent: Bad Request: chat not found", err)

    def test_a_chat_id_that_is_not_a_number_prints_the_brief_and_never_its_value(self):
        stored = {"TELEGRAM_BOT_TOKEN": "T", "TELEGRAM_CHAT_ID": "abc-123-secret"}
        argv = ["--dir", str(self.dir), "--feed", str(self.dir / "spark-ioc-feed.csv"), "--date", DAY.isoformat(),
                "--run-log", str(self.dir / "run.log"), "--send"]
        out, err = io.StringIO(), io.StringIO()
        with patch("keychain.item", side_effect=lambda account, *a, **k: stored.get(account, "")), \
                patch.dict(sys.modules, {"attacker_context": self.attacker_context()}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = spark_brief.main(argv)

        self.assertEqual(code, 1, "the brief did not go out")
        self.assertIn("TELEGRAM_CHAT_ID is not a number", err.getvalue())
        self.assertNotIn("abc-123-secret", out.getvalue() + err.getvalue())
        self.assertTrue(out.getvalue().startswith("Spark brief — Wed 2026-10-28\n"))
        self.assertEqual((self.sent, self.notes), ([], []))
        self.assertFalse(self.marker.exists())

    def test_a_sent_brief_leaves_one_line_in_the_log_and_is_not_printed(self):
        code, out, err = self.main()

        self.assertEqual(out, "Brief sent to Telegram\n")

    def test_without_a_token_the_brief_is_printed_and_no_note_is_made(self):
        code, out, err = self.main(telegram=False)

        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("Spark brief — Wed 2026-10-28\n"))
        self.assertEqual((self.sent, self.notes), ([], []))

    def test_when_telegram_refuses_the_brief_it_is_printed_and_the_exit_status_says_so(self):
        self.refuse = lambda text: text.startswith("Spark brief")

        code, out, err = self.main()

        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("Spark brief — Wed 2026-10-28\n"), "the brief must reach the log")
        self.assertIn("chat not found", err)
        self.assertEqual((self.sent, self.notes), ([], []))

    def test_notes_follow_added_hits_only(self):
        (self.dir / "run.log").write_text(HIT_ADDED + "\n" + HIT_REPORTED + "\n47.79.34.209: added (IP 7/94 malicious)\n")

        code, out, err = self.main()

        self.assertEqual(code, 0, err)
        self.assertEqual([note[0] for note in self.notes], ["c2.example.net"])
        self.assertEqual(len(self.sent), 2)

    def test_a_morning_with_only_a_reported_hit_sends_the_brief_alone(self):
        (self.dir / "run.log").write_text(HIT_REPORTED + "\n" + LONE_TOTALS)

        code, out, err = self.main()

        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.notes, [])

    def test_a_note_that_comes_back_empty_sends_nothing(self):
        context = types.ModuleType("attacker_context")
        context.note = lambda *args, **kwargs: ""

        code, out, err = self.main(context=context)

        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.sent), 1)

    def test_a_note_that_cannot_be_sent_does_not_stop_the_next_and_exits_2_because_the_brief_went_out(self):
        self.refuse = lambda text: text == "note on c2.example.net"

        code, out, err = self.main()

        self.assertEqual(code, 2)
        self.assertIn("c2.example.net", err)
        self.assertEqual(self.sent[-1], "note on 185.1.2.9")
        self.assertTrue(self.sent[0].startswith("Spark brief"))
        self.assertTrue(self.marker.exists(), "the brief was delivered, whatever happened to the notes")

    def test_a_missing_attacker_context_module_exits_2_after_the_brief_went_out(self):
        code, out, err = self.main(context=self.MISSING)

        self.assertEqual(code, 2)
        self.assertIn("attacker_context", err)
        self.assertEqual(len(self.sent), 1)

    # The marker syslog/last-brief.json: the commit the last delivered brief covered, so that the next
    # one counts the rows committed since and no row is counted in two briefs.
    def test_a_delivered_brief_records_the_commit_it_covered(self):
        self.main()

        marker = json.loads(self.marker.read_text())
        self.assertEqual(marker["commit"], self.head)
        self.assertIsInstance(datetime.fromisoformat(marker["delivered"]), datetime)

    def test_a_brief_printed_for_want_of_a_token_counts_as_delivered(self):
        self.main(telegram=False)

        self.assertEqual(json.loads(self.marker.read_text())["commit"], self.head)

    def test_a_brief_that_was_only_printed_on_request_does_not(self):
        self.main(send=False)

        self.assertFalse(self.marker.exists())

    def test_a_refused_brief_leaves_the_marker_alone_so_the_next_covers_both_days(self):
        self.marker.write_text('{"commit": "' + "a" * 40 + '", "delivered": "2026-10-27T07:31:00"}\n')
        before = self.marker.read_text()
        self.refuse = lambda text: text.startswith("Spark brief")

        self.main()

        self.assertEqual(self.marker.read_text(), before)

    def test_a_marker_that_is_not_json_is_ignored_and_replaced(self):
        self.marker.write_text("not json")

        code, out, err = self.main()

        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(json.loads(self.marker.read_text())["commit"], self.head)

    def test_a_marker_that_cannot_be_written_is_a_warning_and_the_brief_still_went_out(self):
        self.marker.mkdir()

        code, out, err = self.main()

        self.assertEqual(code, 0)
        self.assertEqual(len(self.sent), 3)
        self.assertIn("last-brief.json", err)


if __name__ == "__main__":
    unittest.main()
