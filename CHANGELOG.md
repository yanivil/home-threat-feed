# Changelog

All notable changes to this feed are recorded here.

## [Unreleased]

### Added
- A weekly report (`weekly_report.py`, LaunchAgent `com.spark-ioc-feed.weekly`, Sundays 09:30):
  one Telegram message (HTML) about every inbound attempt the gateway blocked in the seven
  capture days ending the Saturday before, Sunday to Saturday: what got through, the totals,
  what they tried, where from (country and network through Team Cymru's bulk whois), research
  scanners and Mirai-type patterns, the feed's changes and how many daily checks finished. It
  names no attacker group, because nothing the system reads does. See the README, "The weekly
  report", and `docs/system-design.md`, D16.
- `syslog/alerts.jsonl`: one JSON line for each live alert sent and each outbound hit the daily
  check found (time, source, kind, device, indicator, action, engines), private like the rest of
  `syslog/`. The weekly report reads it.
- `LICENSE` (MIT, for the code) and `LICENSE-DATA` (CC0 1.0, for `spark-ioc-feed.csv`,
  `unifi-blocklist.txt` and any list derived from the CSV); the README's "License" section
  says which covers what. Until now the repository carried no license and no warranty
  disclaimer. See `docs/system-design.md`, D11.
- `unifi-blocklist.txt`: the feed's `IP` and `IP Range` rows as a bare IPv4 list (ranges as
  CIDR, one entry per line, nothing else) for UniFi gateways, which refresh a Network List
  from a URL but cannot read the CSV. Rendered by `unifi_list.py` and kept in step with the
  feed by GitHub Actions (`.github/workflows/unifi-list.yml` after every push that changes the
  feed, and a step of the monthly re-check); the Mac's jobs do not touch it. See the README,
  "UniFi gateways", and `docs/system-design.md`, D10.
- Two internet-wide scanner networks observed sweeping the WAN IP on 2026-10-19/20:
  Colocatel "ColocationX" (109.205.211.0/24) and Modat B.V. (212.73.148.0/24),
  as `IP Range` indicators plus the individual hosts seen in the Spark logs.
- This changelog.
- A Telegram bot (`telegram_bot.py`, `capture_watcher.py`, LaunchAgent
  `com.spark-ioc-feed.telegram`): live alerts from the Spark's capture with attacker-context
  notes, the morning brief sent by the daily check, and indicators sent from the phone checked
  against a reputation service and added. Only the owner's private chat is served, and values the
  gateway must never block (GitHub, Telegram, Anthropic, the reputation service and the vendor
  list) are refused. See the
  README, "Telegram", and `docs/system-design.md`, D6.
- A news agent (`news_agent.py`, `news_check.sh`, LaunchAgent `com.spark-ioc-feed.news`, 06:30):
  one Claude call with web search and web fetch names the network indicators the week's public
  security reporting lists for home networks (consumer phishing, commodity malware delivery and
  control, fake installers, scam domains); the repository's code drops vendor and shared-platform
  names, stale reports, duplicates and recently checked values and keeps at most 40; the reputation
  service admits them at the usual bar and the verdicts go to `syslog/news-checked.json`, the job's own
  cache, so the daily check's thirty-day memory is untouched. Rows carry `News <report date>
  <theme>`, the theme reduced to plain words, and never name a publication. See the README,
  "News agent", and `docs/system-design.md`, D7.
- `feed_lint.py`: the checks the feed passes before any commit (the exact header, seven fields
  with all but the COMMENT filled in, a VALUE of its TYPE and normalised, no duplicates, no
  hidden characters, none of the hosts this system needs). The daily check, the Telegram bot and
  the monthly re-check run it and commit nothing while it fails; the morning notice or the bot's
  reply names the line to fix. See the README, "Format", and `docs/system-design.md`, D8.

### Changed
- The news check wakes every morning at 06:30 again, but still asks Claude once a week. A reply that
  opened no report and named nothing is asked again after 30 seconds, then every morning until the
  week is read, with one Telegram line when both tries fail. A reported indicator that too few
  engines flag is looked up again 1, 3 and 6 days after its first lookup, at the same bar. Names over
  the 40 lookups a day, or whose lookup got no answer, wait for the next mornings, for up to seven
  days. The list is `syslog/news-waiting.json`; `ASK=1` asks for a new reading by hand. See the
  README, "News agent", and `docs/system-design.md`, D17.
- Live alerts cover only what got through the gateway: a LAN device reaching a feed member, or a
  Threat Prevention detection the gateway let pass (`Got through:`), plus a LAN device's call to a
  known-bad host that an Anti-Bot, Anti-Virus, Anti-Malware or Threat Emulation block stopped
  (`Blocked, check this device:`). Every other blocked row, inbound probes and protocol anomalies
  included, no longer alerts; the weekly report counts them. A feed hit is held 60 seconds, so a
  connection that Threat Prevention then blocks is not reported as having got through; a hold cut
  short by a restart goes out at once with the verdict so far (`Got through` unless a block was
  already seen). Design D16.
- An outbound hit flagged by 5 or more engines is added to the feed (label `Outbound destination -
  Spark syslog <day>`) instead of only reported; one flagged by fewer is still only reported. The
  run log's line ends `added` or `reported`. The bare name of a shared platform is never added:
  the list (`vt_check.SHARED_PLATFORMS`) now also holds hosting and dynamic-DNS names such as
  `github.io`, `web.app`, `duckdns.org`, `ddns.net`, `hopto.org`, `sytes.net` and `ngrok.app`, so a
  hit on one is reported and a specific host under it stays the indicator. Design D16.
- The morning brief is sent only when something got through (an outbound hit) or the system needs
  attention (an error, a quota or unreachable stop, no capture for the day); a single failed
  lookup sends nothing, and a quiet run logs `Nothing got through; no brief sent.` The brief now
  holds one line per outbound hit, the errors and a footer; its counts, sources and indicator
  sections moved to the weekly report. Design D16.
- The news check runs once a week, on Sundays at 06:30, instead of every morning: its
  LaunchAgent gains `Weekday` 0. It already reads the last seven days of reporting, so the
  week stays covered. See `docs/system-design.md`, D15.
- A confirmed row is named `confirmed-<type>-<hash>` instead of `vt-<type>-<hash>` (726 rows
  renamed; a gateway that keys on `UNIQ-NAME` sees them leave and return once, the values blocked
  throughout), the 241 hand-added rows that still credited a research outlet or agency say
  `External report <date>` like the rest, and the lint refuses a `UNIQ-NAME` that names a lookup
  service and a `COMMENT` that credits a source (the bot refuses such a label, the news agent
  drops such a theme). The monthly workflow reads only the `REPUTATION_API_KEY` secret now that
  it is stored. Design D12, second decision.
- Live alerts no longer go out for an inbound Threat Prevention row whose source is already in
  the feed or that the gateway blocked by IP reputation alone; the morning brief counts them
  as before. One scanner range in the feed had produced dozens of alerts a night. Design D13.
- The feed names no lookup service: a row's closing note is `confirmed <date>` or `added unchecked
  <date>` (the engine count left the comment; `CONFIDENCE` is unchanged), 46 rows that credited one
  research outlet say `External report`, and the lint refuses a comment that names a service (the
  bot refuses such a label, the news agent drops such a theme). The programs' own messages say `the service` and `engines` too, and the monthly workflow's
  secret is `REPUTATION_API_KEY` (the Keychain account is unchanged). Design D12.
- The repository is `yanivil/home-threat-feed` (it was `spark-ioc-feed`): a name friends can read when
  they set the feed up on their own gateway. The raw feed URL changed with it; the old URL
  redirects for as long as the old name stays unused. The file name `spark-ioc-feed.csv` is
  unchanged.
- The repository names nothing of the owner's network: fixtures and docs use stand-in addresses
  and a stand-in gateway name. `actions/checkout` is pinned to a commit (v4.4.0), and the
  repository's Actions settings require every action to be pinned that way.
- The COMMENT column names no vendor: 1,230 rows that read `<vendor> export <date>` or named a
  national alert now read `External export <date>` or `External alert phishing` (the group and
  the dates are unchanged), and `cyberint_xlsx.py` writes the External label from now on.
- The daily check spends its lookups on inbound sources first, then the 40 busiest outbound
  addresses (`--max-ips`), then outbound names, where three or more hosts under one apex are
  one lookup of the apex (hosts under a shared platform such as `netlify.app` excepted; a hit
  on a family lists its hosts): on a full day's capture (accepted connections included) the names
  alone exceeded the whole budget and the inbound sources the feed is built from were never
  reached. See `docs/system-design.md`, D9.
- Of the free key's 500 lookups a day, 40 now go to the news check at 06:30; the bot
  and runs by hand share 60 (100 until now), the daily check keeps its 400.
- `syslog_receiver.py` keeps only the gateway's datagrams (`--source`, by default the default
  route's gateway) and writes one capture line per datagram.
- The Spark's system log lines, now forwarded with the security logs, are recognised and never
  read as traffic.
- Live alerts: explicit Threat Prevention actions only, at most ten in ten minutes, notes capped
  and written in a thread of their own; a same-day restart alerts what it missed as `late:`.
- The daily check gives the feed lock back right after its push and always ends with one
  Telegram message (`Daily check failed: <reason>` when it fails before its check).
- Reputation lookups: a 429 is tried once more after 61 s, and notes and `/who` skip the lookup
  while a feed check runs.
- One duplicate check for every insert path (`vt_check.FeedMembers`): `vt_check.py` and
  `--trusted` now also report `in-feed` for an address inside one of the feed's `IP Range` rows
  instead of looking it up or adding it as a second row.

### Fixed
- A lookup the reputation service does not answer (a timeout, a refused or reset connection, a
  reply cut short) no longer ends the program with a traceback: `vt_check` tries it once more
  after 10 seconds, then reports it as `unreachable` and goes on; three unanswered in a row
  stop the run like the quota does, with the rows done so far kept. The daily check of
  2026-10-31 had died that way, with no brief. Design D14.

## [1.0.0] - 2026-10-19

### Added
- Initial feed with two test indicators (`example.com` domain, EICAR MD5).
- README with feed URL, column reference and editing rules.
