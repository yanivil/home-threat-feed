import gzip
import tempfile
import unittest
from datetime import date
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
