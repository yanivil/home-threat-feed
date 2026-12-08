import contextlib
import gzip
import io
import json
import os
import subprocess
import tempfile
import unittest
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest import mock

import telegram_api
import weekly_report

WAN = "185.1.3.47"  # the gateway's own address, learned from the day's translations


def row(src, dst, action="drop", proto="6", svc="23", blade="VPN-1 & FireWall-1", **extra):
    fields = {"Action": action, "Uuid": "{0x1}", "src": src, "dst": dst, "proto": proto, "svc": svc,
              "ProductName": blade, **extra}
    return "2026-12-07T10:00:00 " + " ".join(f'{key}="{value}"' for key, value in fields.items())


TRANSLATION = ('2026-12-07T10:00:01 Action="accept" Uuid="{0x2}" src="192.168.50.20" dst="185.1.2.5" '
               f'proto="6" svc="443" xlatesrc="{WAN}" ProductName="VPN-1 & FireWall-1"')


class FakeSocket:
    def __init__(self, answer):
        self.answer, self.sent, self.closed = answer, b"", False

    def sendall(self, data):
        self.sent += data

    def recv(self, size):
        chunk, self.answer = self.answer[:size], self.answer[size:]
        return chunk

    def close(self):
        self.closed = True


class WeekTests(unittest.TestCase):
    def test_week_ends_on_the_saturday_before(self):
        self.assertEqual(weekly_report.week(date(2026, 12, 13)), (date(2026, 12, 6), date(2026, 12, 12)))
        self.assertEqual(weekly_report.week(date(2026, 12, 14)), (date(2026, 12, 6), date(2026, 12, 12)))
        self.assertEqual(weekly_report.week(date(2026, 12, 12)), (date(2026, 11, 29), date(2026, 12, 5)))


class CountBlocksTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def day(self, day, *lines, gz=False):
        name = f"spark-{day}.log"
        text = "\n".join(lines) + "\n"
        if gz:
            with gzip.open(self.dir / (name + ".gz"), "wt", encoding="utf-8") as f:
                f.write(text)
        else:
            (self.dir / name).write_text(text, encoding="utf-8")

    def count(self, first=date(2026, 12, 7), last=date(2026, 12, 7)):
        return weekly_report.count_blocks(self.dir, first, last)

    def test_counts_inbound_blocks_from_firewall_reputation_and_threat_prevention(self):
        self.day("2026-12-07",
                 row("185.1.2.10", WAN),
                 row("185.1.2.10", WAN, action="reject"),
                 row("185.1.2.11", WAN, action="Prevent", blade="Anti Malware", proto="6", svc="",
                     **{"Protection Type": "IP reputation"}),
                 row("185.1.2.12", WAN, action="block", blade="IPS", svc="445"))
        result = self.count()
        self.assertEqual(result["attempts"], 4)
        self.assertEqual(result["sources"]["185.1.2.10"], 2)
        self.assertEqual(set(result["sources"]), {"185.1.2.10", "185.1.2.11", "185.1.2.12"})
        self.assertEqual(result["missing"], [])

    def test_leaves_out_accepts_lan_destinations_and_lan_sources(self):
        self.day("2026-12-07",
                 row("185.1.2.10", WAN, action="accept"),
                 row("185.1.2.10", WAN, action="detect", blade="Anti-Bot"),
                 row("185.1.2.10", "192.168.1.5"),
                 row("185.1.2.10", "255.255.255.255", proto="17", svc="67"),
                 row("192.168.1.5", "185.1.2.20"),
                 row("185.1.2.10", WAN, blade="Some Other Blade"),
                 row("185.1.2.13", WAN))
        result = self.count()
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(list(result["sources"]), ["185.1.2.13"])

    def test_leaves_out_the_days_wan_address_learned_from_its_translations(self):
        self.day("2026-12-07", TRANSLATION, row(WAN, "185.1.2.99"), row("185.1.2.14", WAN))
        result = self.count()
        self.assertEqual(result["attempts"], 1)
        self.assertNotIn(WAN, result["sources"])

    def test_categories_name_known_ports_ping_and_bad_reputation(self):
        self.day("2026-12-07",
                 row("185.1.2.10", WAN, svc="23"),
                 row("185.1.2.11", WAN, svc="23"),
                 row("185.1.2.12", WAN, proto="17", svc="123"),
                 row("185.1.2.13", WAN, proto="6", svc="31402"),
                 row("185.1.2.14", WAN, proto="1", svc=""),
                 row("185.1.2.15", WAN, proto="6", svc="http"),
                 row("185.1.2.16", WAN, action="Prevent", blade="Anti Malware", svc="23",
                     **{"Protection Type": " IP Reputation "}))
        cats = self.count()
        self.assertEqual(cats["categories"], {"Telnet 23": 2, "NTP 123": 1, "Port 31402": 1, "Ping": 1,
                                              "Other": 1, "Bad reputation": 1})
        self.assertEqual(cats["category_sources"]["Telnet 23"], {"185.1.2.10", "185.1.2.11"})
        self.assertEqual(weekly_report.category({"proto": "6", "svc": "7547"}), "TR-069 7547")

    def test_reads_a_gzipped_day(self):
        self.day("2026-12-07", row("185.1.2.10", WAN), gz=True)
        self.assertEqual(self.count()["attempts"], 1)

    def test_a_missing_day_is_listed_in_missing(self):
        self.day("2026-12-07", row("185.1.2.10", WAN))
        result = self.count(date(2026, 12, 6), date(2026, 12, 8))
        self.assertEqual(result["missing"], [date(2026, 12, 6), date(2026, 12, 8)])
        self.assertEqual(result["attempts"], 1)

    def test_unparseable_lines_are_skipped(self):
        self.day("2026-12-07", 'garbage Action="drop" src="not-an-ip" dst="x"', "", row("185.1.2.10", WAN))
        self.assertEqual(self.count()["attempts"], 1)


class WhoisTests(unittest.TestCase):
    ANSWER = (b"AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n"
              b"4766    | 185.1.2.10       | 185.1.2.0/24        | KR | apnic    | 1997-01-01 | KIXS-AS-KR-KR - Korea Telecom, KR\n"
              b"16509   | 185.1.2.11       | 185.1.2.0/24        | US | arin     | 2000-01-01 | AMAZON-02, US\n"
              b"garbage line without bars\n"
              b"NA      | 185.1.2.12       | NA                  | NA | NA       | NA         | NA\n")

    def test_whois_sends_one_bulk_query_and_parses_the_verbose_answer(self):
        sock = FakeSocket(self.ANSWER)
        calls = []

        def connect(address, timeout=None):
            calls.append((address, timeout))
            return sock

        result = weekly_report.whois(["185.1.2.10", "185.1.2.11", "185.1.2.12", "185.1.2.13"], connect=connect)
        self.assertEqual(calls, [(("whois.cymru.com", 43), 60)])
        self.assertEqual(sock.sent, b"begin\nverbose\n185.1.2.10\n185.1.2.11\n185.1.2.12\n185.1.2.13\nend\n")
        self.assertEqual(result, {"185.1.2.10": (4766, "KR", "KIXS-AS-KR-KR - Korea Telecom, KR"),
                                  "185.1.2.11": (16509, "US", "AMAZON-02, US")})
        self.assertTrue(sock.closed)

    def test_whois_with_no_addresses_does_no_io(self):
        def connect(*args, **kwargs):
            raise AssertionError("must not connect")

        self.assertEqual(weekly_report.whois([], connect=connect), {})

    def test_whois_failure_propagates_for_the_caller(self):
        def connect(address, timeout=None):
            raise OSError("unreachable")

        with self.assertRaises(OSError):
            weekly_report.whois(["185.1.2.10"], connect=connect)


class NetworkNameTests(unittest.TestCase):
    def test_network_name_strips_handle_and_country_and_cuts_long_names(self):
        self.assertEqual(weekly_report.network_name("KIXS-AS-KR-KR - Korea Telecom, KR"), "Korea Telecom")
        self.assertEqual(weekly_report.network_name("AMAZON-02, US"), "AMAZON-02")
        self.assertEqual(weekly_report.network_name("PLAIN"), "PLAIN")
        self.assertEqual(weekly_report.network_name("X - " + "A" * 60 + ", DE"), "A" * 40)
        self.assertEqual(weekly_report.network_name(""), "")


class ConstantsTests(unittest.TestCase):
    def test_scanner_asns_and_mirai_labels(self):
        self.assertEqual(weekly_report.SCANNER_ASNS[398324], "Censys")
        self.assertIn("Telnet 2323", weekly_report.MIRAI_LABELS)




# ---- Task 8: the verdict, the feed, the checks, the message and sending it ----

def verdict(through=(), blocked=(), reported=()):
    return {"through": list(through), "blocked": list(blocked), "reported": list(reported)}


NO_FEED = (0, 0)
NO_RUNS = {"started": 0, "finished": 0, "stops": [], "running": False, "failed_lookups": 0}
INFO = {"185.1.2.1": (4766, "KR", "KIXS-AS-KR-KR - Korea Telecom, KR"),
        "185.1.2.2": (398324, "US", "CENSYS-ARIN-01, US"),
        "185.1.2.3": (16509, "US", "AMAZON-02, US"),
        "185.1.2.4": (209334, "NL", "MODAT-AS - Modat B.V., NL")}


def full_counts():
    return {"attempts": 1000,
            "sources": Counter({"185.1.2.1": 400, "185.1.2.2": 300, "185.1.2.3": 200, "185.1.2.4": 60,
                                "185.1.2.5": 40}),
            "categories": Counter({"Telnet 23": 500, "Port 31402": 300, "Bad reputation": 100, "SSH 22": 50,
                                   "Web 80": 30, "Redis 6379": 10, "MySQL 3306": 5, "SMB 445": 3, "Ping": 2}),
            "category_sources": {"Port 31402": {"185.1.2.1", "185.1.2.2", "185.1.2.3"},
                                 "Telnet 23": {"185.1.2.1", "185.1.2.2"},
                                 "Recorders 34567": {"185.1.2.2", "185.1.2.5"}},
            "missing": []}


class AlertCountsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "alerts.jsonl"

    def write(self, *lines):
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    @staticmethod
    def rec(time, kind, source="live"):
        return json.dumps({"time": time, "source": source, "kind": kind, "engines": None})

    def test_the_verdict_counts_each_kind_with_its_days(self):
        self.write(self.rec("2026-12-01T10:00:00", "through"),
                   self.rec("2026-12-03T10:00:00", "added", "daily"),
                   self.rec("2026-12-03T11:00:00", "blocked"),
                   self.rec("2026-12-05T23:59:59", "reported", "daily"),
                   self.rec("2026-11-30T23:59:59", "through"),    # before the week
                   self.rec("2026-12-07T00:00:00", "through"))    # the end is exclusive
        result = weekly_report.alert_counts(self.path, datetime(2026, 12, 1), datetime(2026, 12, 7))
        self.assertEqual(result, {"through": [date(2026, 12, 1), date(2026, 12, 3)],
                                  "blocked": [date(2026, 12, 3)], "reported": [date(2026, 12, 5)]})

    def test_malformed_alert_lines_are_skipped(self):
        self.write('{"time": "2026-12-01T10:00:0', "not json", "[1, 2]", "42", '{"kind": "through"}',
                   '{"time": "yesterday", "kind": "through"}', '{"time": 5, "kind": "through"}',
                   '{"time": "2026-12-01T10:00:00", "kind": "mystery"}',
                   self.rec("2026-12-02T10:00:00", "through"))
        result = weekly_report.alert_counts(self.path, datetime(2026, 12, 1), datetime(2026, 12, 7))
        self.assertEqual(result, verdict(through=[date(2026, 12, 2)]))

    def test_a_missing_file_gives_empty_lists(self):
        result = weekly_report.alert_counts(self.path, datetime(2026, 12, 1), datetime(2026, 12, 7))
        self.assertEqual(result, verdict())


class FeedChangesTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.feed = self.dir / "feed.csv"

    def commit(self, when, *rows):
        self.feed.write_text("# UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT\n"
                             + "".join(f"{row}\n" for row in rows), encoding="utf-8")
        env = {**os.environ, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
        for args in (["add", "feed.csv"],
                     ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                      "commit", "-q", "-m", "x"]):
            subprocess.run(["git", *args], cwd=self.dir, env=env, check=True, capture_output=True)

    def row(self, name, value, comment="c"):
        return f"{name},{value},IP,high,high,AB,{comment}"

    def make_history(self):
        subprocess.run(["git", "init", "-q"], cwd=self.dir, check=True, capture_output=True)
        a, b, c, d = "185.1.2.1", "185.1.2.2", "185.1.2.3", "185.1.2.4"
        self.commit("2026-11-25T08:00:00", self.row("a", a), self.row("b", b))
        self.commit("2026-12-02T08:00:00", self.row("a", a, "rewritten in place"), self.row("b", b),
                    self.row("c", c))
        self.commit("2026-12-04T08:00:00", self.row("a", a, "rewritten in place"), self.row("c", c),
                    self.row("d", d))
        self.commit("2026-12-10T08:00:00", self.row("e", "185.1.2.5"))

    def test_feed_changes_counts_rows_by_value_and_ignores_rewrites(self):
        self.make_history()
        self.assertEqual(weekly_report.feed_changes(self.feed, datetime(2026, 11, 30), datetime(2026, 12, 7)),
                         (2, 1))

    def test_no_commit_before_the_start_counts_from_the_empty_tree(self):
        self.make_history()
        self.assertEqual(weekly_report.feed_changes(self.feed, datetime(2026, 11, 1), datetime(2026, 12, 7)),
                         (3, 0))

    def test_outside_a_repository_it_is_nothing(self):
        self.feed.write_text("# header\n", encoding="utf-8")
        self.assertEqual(weekly_report.feed_changes(self.feed, datetime(2026, 11, 30), datetime(2026, 12, 7)),
                         (0, 0))


def run_block(day, *lines, finish=True):
    text = [f"2026-12-{day:02d} 07:30:00 Daily check starting: last 1 day(s)", *lines]
    if finish:
        text += [f"2026-12-{day:02d} 08:10:00 Brief sent to Telegram", f"2026-12-{day:02d} 08:11:00 Daily check done"]
    return "\n".join(text)


class ChecksTests(unittest.TestCase):
    WINDOW = (datetime(2026, 11, 30), datetime(2026, 12, 8))

    def test_checks_counts_finished_stopped_running_and_failed_lookups(self):
        log = "\n".join([
            run_block(29, "185.1.2.9: error (HTTP 500 )"),   # before the window
            run_block(1),
            run_block(2, "185.1.2.7: error (HTTP 500 )", "185.1.2.8: unreachable (timed out)",
                      "185.1.2.9: quota (HTTP 429 - stopping)"),
            run_block(3, "Lookup quota reached; 5 indicators still need checking.",
                      "2026-12-03 08:05:00 ERROR: spark_logs.py exited 1"),
            run_block(4), run_block(5), run_block(6),
            run_block(7, finish=False)])
        self.assertEqual(weekly_report.checks(log, *self.WINDOW),
                         {"started": 7, "finished": 6, "stops": ["lookup quota"], "running": True,
                          "failed_lookups": 2})

    def test_a_service_that_did_not_answer_is_a_stop(self):
        log = run_block(2, "The reputation service did not answer; 3 indicators still need checking.")
        result = weekly_report.checks(log, *self.WINDOW)
        self.assertEqual(result["stops"], ["service did not answer"])
        self.assertFalse(result["running"])

    def test_a_run_cut_short_in_the_log_is_not_finished(self):
        log = "\n".join(["garbage", "2026-12-0", "Daily check starting",
                         "2026-12-06 07:30:00 Daily check starting: x", "2026-12-06 07:31:00 Brief se"])
        result = weekly_report.checks(log, *self.WINDOW)
        self.assertEqual((result["started"], result["finished"], result["running"]), (1, 0, True))

    def test_an_errored_run_is_not_running(self):
        log = run_block(2, "2026-12-02 07:31:00 ERROR: git pull failed", finish=False)
        result = weekly_report.checks(log, *self.WINDOW)
        self.assertEqual((result["started"], result["finished"], result["running"]), (1, 0, False))

    def test_an_empty_log_is_nothing(self):
        self.assertEqual(weekly_report.checks("", *self.WINDOW), NO_RUNS)


class RenderTests(unittest.TestCase):
    FIRST, LAST = date(2026, 12, 6), date(2026, 12, 12)

    def render(self, **kw):
        args = {"verdict": verdict(), "counts": full_counts(), "info": INFO, "feed": NO_FEED, "runs": NO_RUNS}
        args.update(kw)
        return weekly_report.render(self.FIRST, self.LAST, args["verdict"], args["counts"], args["info"],
                                    args["feed"], args["runs"])

    def test_render_matches_the_chosen_layout(self):
        text = self.render(
            verdict=verdict(through=[date(2026, 12, 8), date(2026, 12, 10), date(2026, 12, 10)],
                            blocked=[date(2026, 12, 7)], reported=[date(2026, 12, 9)]),
            feed=(3, 0),
            runs={"started": 7, "finished": 5, "stops": ["lookup quota", "service did not answer"],
                  "running": True, "failed_lookups": 2})
        self.assertEqual(text.split("\n"), [
            "<b>Weekly report, 6 to 12 December</b>",
            "",
            "Got through: 3 (Tue, Thu)",
            "Blocked, check the device: 1 (Mon)",
            "Possibly bad, not added: 1 (Wed)",
            "",
            "Blocked <b>1,000</b> attempts from <b>5</b> addresses.",
            "",
            "<b>What they tried</b>",
            "<pre>Telnet 23        500",
            "Port 31402       300",
            "Bad reputation   100",
            "SSH 22            50",
            "Web 80            30",
            "Redis 6379        10",
            "MySQL 3306         5",
            "Everything else    5</pre>",
            "Port 31402 came from 3 addresses.",
            "",
            "<b>Where from</b>",
            "US 50%, KR 40%, NL 6%. Busiest networks: Korea Telecom, CENSYS-ARIN-01, AMAZON-02.",
            "",
            "<b>Who</b>",
            "Named attacker group: none found.",
            "Research scanners (Censys, Modat): 36%.",
            "Mirai-type pattern: 3 addresses tried telnet 23/2323 or the recorder port 34567, "
            "the way Mirai-type botnets spread.",
            "Rest: unattributed.",
            "",
            "<b>Busiest addresses</b>",
            "<pre>185.1.2.1  400  KR",
            "185.1.2.2  300  US",
            "185.1.2.3  200  US",
            "185.1.2.4   60  NL</pre>",
            "",
            "<b>Feed:</b> 3 added, none removed.",
            "",
            "<b>Checks:</b> 5 of 7 daily checks finished, 2 of them stopped early "
            "(lookup quota, service did not answer), one still running. 2 single lookups failed.",
        ])

    def test_dates_across_months_name_both(self):
        text = weekly_report.render(date(2026, 11, 29), date(2026, 12, 5), verdict(), full_counts(), INFO,
                                    NO_FEED, NO_RUNS)
        self.assertEqual(text.split("\n")[0], "<b>Weekly report, 29 November to 5 December</b>")

    def test_nothing_got_through_reads_as_one_line(self):
        text = self.render()
        self.assertEqual(text.split("\n")[2], "Nothing got through. No device reached a listed address.")
        self.assertNotIn("Got through:", text)

    def test_the_checks_line_without_stops_or_failures(self):
        text = self.render(runs={"started": 3, "finished": 3, "stops": [], "running": False, "failed_lookups": 0})
        self.assertTrue(text.endswith("<b>Checks:</b> 3 of 7 daily checks finished."))
        text = self.render(runs={"started": 8, "finished": 8, "stops": [], "running": False, "failed_lookups": 1})
        self.assertTrue(text.endswith("<b>Checks:</b> 8 of 8 daily checks finished. 1 single lookup failed."))

    def test_the_feed_line_counts_removals(self):
        self.assertIn("<b>Feed:</b> none added, 1 removed.", self.render(feed=(0, 1)))

    def test_whois_failure_keeps_the_report_with_the_unavailable_line(self):
        text = self.render(info=None)
        self.assertIn("<b>Where from</b>\nCountry and network lookup unavailable this week.", text)
        self.assertNotIn("Research scanners", text)
        self.assertIn("Mirai-type pattern", text)
        self.assertIn("<pre>185.1.2.1  400\n185.1.2.2  300\n185.1.2.3  200\n185.1.2.4   60</pre>", text)

    def test_a_missing_capture_day_is_named_and_the_rest_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            for day in (6, 7, 8, 10, 11, 12):
                text = row("185.1.2.10", WAN).replace("2026-12-07", f"2026-12-{day:02d}")
                (Path(tmp) / f"spark-2026-12-{day:02d}.log").write_text(text + "\n", encoding="utf-8")
            counts = weekly_report.count_blocks(tmp, self.FIRST, self.LAST)
        text = self.render(counts=counts, info={})
        self.assertEqual(counts["attempts"], 6)
        self.assertIn("Blocked <b>6</b> attempts from <b>1</b> addresses.", text)
        self.assertEqual(text.split("\n")[-1], "No capture for Wed 9 Dec: the receiver was down.")
        self.assertIn("\n\nNo capture for", text)

    def test_a_week_with_no_attempts_skips_the_tables(self):
        counts = {"attempts": 0, "sources": Counter(), "categories": Counter(), "category_sources": {},
                  "missing": []}
        text = self.render(counts=counts)
        for gone in ("What they tried", "Where from", "Busiest addresses", "Research scanners",
                     "Mirai-type", "<pre>"):
            self.assertNotIn(gone, text)
        self.assertIn("Blocked <b>0</b> attempts from <b>0</b> addresses.", text)
        self.assertIn("<b>Who</b>\nNamed attacker group: none found.", text)

    def test_inserted_text_is_escaped_and_the_message_fits(self):
        counts = full_counts()
        counts["categories"]["Port 31402"] = 300
        names = ["<b>Evil & Co</b>, XX", "A" * 200 + ", XX", "<i>" * 80, "B" * 200]
        info = {address: (65000 + n, "US", name) for n, (address, name) in enumerate(zip(INFO, names))}
        every_day = [date(2026, 12, 6) + timedelta(days=n) for n in range(7)]
        text = self.render(verdict=verdict(through=every_day, blocked=every_day, reported=every_day),
                           counts=counts, info=info, feed=(1234, 567),
                           runs={"started": 9, "finished": 4, "stops": ["lookup quota", "service did not answer"],
                                 "running": True, "failed_lookups": 40})
        self.assertIn("&lt;b&gt;Evil &amp; Co", text)
        self.assertNotIn("<b>Evil", text)
        self.assertNotIn("<i>", text)
        self.assertNotIn("A" * 41, text)
        self.assertLessEqual(len(text), telegram_api.MESSAGE_LIMIT)
        self.assertIn("Got through: 7 (Sun, Mon, Tue, Wed, Thu, Fri, Sat)", text)


class MainTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        (self.dir / "spark-2026-12-01.log").write_text(row("185.1.2.1", WAN) + "\n", encoding="utf-8")
        (self.dir / "alerts.jsonl").write_text(
            json.dumps({"time": "2026-12-02T10:00:00", "source": "live", "kind": "through"}) + "\n", encoding="utf-8")
        self.feed = self.dir / "feed.csv"
        self.feed.write_text("# header\n", encoding="utf-8")
        self.log = self.dir / "daily.log"
        self.log.write_text("", encoding="utf-8")
        self.args = ["--dir", str(self.dir), "--feed", str(self.feed), "--daily-log", str(self.log),
                     "--today", "2026-12-07"]
        patcher = mock.patch.object(weekly_report, "whois", return_value=INFO)
        self.whois = patcher.start()
        self.addCleanup(patcher.stop)

    def run_main(self, *extra, bot=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(telegram_api, "from_keychain", return_value=bot), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = weekly_report.main([*self.args, *extra])
        return status, out.getvalue(), err.getvalue()

    def test_main_sends_html_once_and_logs_it(self):
        bot = mock.Mock()
        status, out, _ = self.run_main("--send", bot=bot)
        self.assertEqual(status, 0)
        bot.send_message.assert_called_once()
        text = bot.send_message.call_args.args[0]
        self.assertEqual(bot.send_message.call_args.kwargs, {"parse_mode": "HTML"})
        self.assertTrue(text.startswith("<b>Weekly report, 29 November to 5 December</b>"))
        self.assertIn("Got through: 1 (Wed)", text)
        lines = out.splitlines()
        self.assertTrue(lines[0].endswith(" Weekly report starting"))
        self.assertTrue(lines[-1].endswith(" Weekly report sent"))
        self.assertEqual(self.whois.call_args.args[0], ["185.1.2.1"])

    def test_main_without_a_bot_prints_the_report(self):
        status, out, err = self.run_main("--send", bot=None)
        self.assertEqual(status, 0)
        self.assertIn("<b>Weekly report, 29 November to 5 December</b>", out)
        self.assertNotIn("Weekly report sent", out)

    def test_main_without_send_prints_and_sends_nothing(self):
        bot = mock.Mock()
        status, out, _ = self.run_main(bot=bot)
        self.assertEqual(status, 0)
        bot.send_message.assert_not_called()
        self.assertIn("Blocked <b>1</b> attempts from <b>1</b> addresses.", out)

    def test_whois_failure_still_sends_the_report(self):
        self.whois.side_effect = OSError("down")
        bot = mock.Mock()
        status, _, _ = self.run_main("--send", bot=bot)
        self.assertEqual(status, 0)
        self.assertIn("Country and network lookup unavailable this week.", bot.send_message.call_args.args[0])

    def test_a_refusing_telegram_prints_the_message_and_exits_1(self):
        bot = mock.Mock()
        bot.send_message.side_effect = telegram_api.TelegramError("message over the limit")
        status, out, err = self.run_main("--send", bot=bot)
        self.assertEqual(status, 1)
        self.assertIn("<b>Weekly report, 29 November", out)
        self.assertIn("message over the limit", err)
        self.assertNotIn("Weekly report sent", out)

    def test_a_crash_sends_the_plain_failure_notice_and_exits_1(self):
        bot = mock.Mock()
        with mock.patch.object(weekly_report, "count_blocks", side_effect=ValueError("boom")):
            status, out, err = self.run_main("--send", bot=bot)
        self.assertEqual(status, 1)
        bot.send_message.assert_called_once_with("Weekly report failed: ValueError; see weekly-report.log")
        self.assertIn("Traceback", err)
        self.assertIn("ValueError: boom", err)

    def test_a_crash_without_send_sends_nothing(self):
        bot = mock.Mock()
        with mock.patch.object(weekly_report, "count_blocks", side_effect=ValueError("boom")):
            status, _, err = self.run_main(bot=bot)
        self.assertEqual(status, 1)
        bot.send_message.assert_not_called()

    def test_a_week_with_no_attempts_does_not_ask_whois(self):
        for path in self.dir.glob("spark-*.log"):
            path.unlink()
        status, out, _ = self.run_main()
        self.assertEqual(status, 0)
        self.whois.assert_not_called()
        self.assertIn("No capture for", out)


class PlistTest(unittest.TestCase):
    def test_runs_the_report_on_sundays_at_0930_under_python_app_and_logs_under_library(self):
        import plistlib
        path = Path(__file__).resolve().parent.parent / "launchd" / "com.spark-ioc-feed.weekly.plist"
        plist = plistlib.loads(path.read_bytes())
        program, script, flag = plist["ProgramArguments"]

        self.assertEqual(plist["Label"], "com.spark-ioc-feed.weekly")
        # Python.app is the one program macOS lets read the external disk from launchd; it runs
        # the script directly, so no bash is involved.
        self.assertTrue(program.endswith("/Python.app/Contents/MacOS/Python"), program)
        self.assertEqual(script, plist["WorkingDirectory"] + "/weekly_report.py")
        self.assertEqual(flag, "--send")
        self.assertEqual(plist["StartCalendarInterval"], {"Weekday": 0, "Hour": 9, "Minute": 30})
        log = plist["StandardOutPath"]
        self.assertTrue(log.endswith("/Library/Logs/spark-ioc-feed/weekly-report.log"), log)
        self.assertEqual(plist["StandardErrorPath"], log)
        self.assertNotIn("RunAtLoad", plist, "a weekly job must not fire on every login")


if __name__ == "__main__":
    unittest.main()
