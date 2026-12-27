# Spark IoC feed: how the system fits together, and why

The README says how to run each script. This document says what the whole thing is for,
how the pieces connect, which rules they enforce, and the decisions behind them with what
each one produced. Dates are when a decision was taken or an outcome observed.

## 1. Purpose

A Check Point Spark 1595 gateway protects a home network. The gateway blocks whatever is in a
custom IoC feed it pulls from GitHub (`spark-ioc-feed.csv`). This system keeps that feed
worth pulling: it grows it from what the gateway itself sees, from vendor reporting, and from
indicators added by hand; it checks every candidate against a reputation service before adding
it; it re-verifies rows as they age and drops the ones that stopped being malicious; and it
tells the owner when something on the LAN reached a known-bad destination.

## 2. Components and data flow (as built on 2026-10-28; the news job added 2026-10-29)

```
Spark 1595 (the LAN gateway)                    GitHub: yanivil/home-threat-feed
   | security logs, syslog over UDP 5514              ^            |
   v                                                  | push       | the Spark pulls
iMac "home-server" (on the LAN), user home-server     |            v  spark-ioc-feed.csv
   |                                                  |
   +-- syslog_receiver.py  (LaunchAgent com.spark-ioc-feed.syslog, always on)
   |      -> syslog/spark-YYYY-MM-DD.log   one entry per line, one file per day
   |
   +-- daily_check.sh      (LaunchAgent com.spark-ioc-feed.daily, 07:30)
   |      feed lock -> git pull -> feed_lint.py -> spark_logs.py --days 2 --check -> vt_check.run() -> CSV
   |      -> feed_lint.py -> commit, push
   |      -> spark_brief.py --send (the morning brief to Telegram, only when something got through
   |         or the system needs attention; D16)
   |      an outbound hit at 5+ engines is added to the feed; each hit is appended to syslog/alerts.jsonl
   |      macOS notification on outbound hits and on errors; a Telegram notice when a run fails
   |
   +-- news_check.sh       (LaunchAgent com.spark-ioc-feed.news, 06:30 daily)
   |      news_agent.py (once a week, Claude: web search + web fetch, filtered by our code)
   |      -> syslog/news-waiting.json -> what is due today, at most 40 -> syslog/news-<date>.txt (D17)
   |      -> feed lock -> git pull -> news_agent.py --check -> CSV -> feed_lint.py -> commit, push
   |      a Telegram notice when a run fails; no brief of its own
   |
   +-- telegram_bot.py     (LaunchAgent com.spark-ioc-feed.telegram, always on)
   |      Telegram <-> commands (add indicators: feed lock -> git pull -> vt_check.run() -> CSV -> commit, push)
   |      live watcher (capture_watcher.py): syslog/spark-<today>.log -> alerts (capped) for what got
   |      through, and for a LAN device's blocked call to a known-bad host (D16); a feed hit is
   |      held 60 s first; each alert sent is appended to syslog/alerts.jsonl
   |      note thread: attacker notes (attacker_context.py), capped
   |
   +-- weekly_report.py    (LaunchAgent com.spark-ioc-feed.weekly, Sundays 09:30)
   |      the week's capture + syslog/alerts.jsonl + the daily check's log + the feed's git history
   |      + Team Cymru's bulk whois -> one Telegram message (HTML) about every inbound attempt (D16)
   |
   +-- by hand: vt_check.py <indicators> | --trusted | cyberint_xlsx.py -> TSV -> vt_check.py --trusted

GitHub Actions, 1st of the month: .github/workflows/recheck.yml -> vt_check.py --recheck -> CSV -> unifi_list.py
GitHub Actions, after every push that changes the CSV: .github/workflows/unifi-list.yml -> unifi_list.py -> unifi-blocklist.txt
   (the feed's addresses as a bare IPv4 list, for UniFi gateways; the Mac's jobs never touch it: D10)
```

| Piece | Runs | Reads | Writes |
|---|---|---|---|
| `syslog_receiver.py` | always, restarted by launchd if it dies | UDP 5514, the gateway's datagrams only (`--source`, by default the default route's gateway) | `syslog/spark-<day>.log`, one line per entry; its log names the source it receives from and the ones it drops |
| `daily_check.sh` | 07:30 daily (a run missed while asleep happens on wake) | capture of the last 2 days, `syslog/checked.json`, `syslog/allow.txt`, the lookup key from the Keychain | the feed, `syslog/checked.json`, `syslog/.feed-lock` (taken after the retention step, given back right after the push), `~/Library/Logs/spark-ioc-feed/daily-check.log`, a notification, and as its last step the morning brief |
| `news_check.sh` | 06:30 daily; the model is asked once a week (D15, D17) | the Anthropic key from the Keychain (through `news_agent.py`), then the feed and the lookup key | `syslog/news-<day>.txt`, `syslog/news-waiting.json`, the feed, `syslog/news-checked.json`, `syslog/.feed-lock` (taken after the model call, given back right after the push), `~/Library/Logs/spark-ioc-feed/news-check.log`, a Telegram notice on failure |
| `news_agent.py` | from the news job or by hand | the Anthropic API (Opus 5.5 with web search and web fetch), the feed, `syslog/checked.json` and `syslog/news-checked.json` (read), `syslog/allow.txt`, `syslog/news-waiting.json`; with `--check`, the reputation service | the waiting list and the day's candidates file (the `vt_check.py -f` format), one `news usage:` line a call; with `--check`, the rows the service confirms and every verdict on the waiting list and in `syslog/news-checked.json` (never the daily check's cache) |
| `syslog_retention.py` | first step of the daily job | capture file names (the date in them) | `.log` → `.log.gz` after 7 days; removes both after 180 |
| `spark_logs.py` | from the daily job or by hand | capture files, plain or `.gz` | feed rows (through `vt_check.run`) |
| `vt_check.py` | by hand, from the daily job, from Actions | the reputation service's API | feed rows; with `--recheck`, rewrites rows in place |
| `cyberint_xlsx.py` | by hand | Cyberint `.xlsx` exports | a TSV for `vt_check.py --trusted` |
| `recheck.yml` | monthly on GitHub | the feed, `REPUTATION_API_KEY` secret | the feed, and `unifi-blocklist.txt` rendered from it in the same commit |
| `unifi_list.py` | from `unifi-list.yml` and `recheck.yml` on GitHub, or by hand | the feed | `unifi-blocklist.txt`: the `IP` and `IP Range` rows as a bare IPv4 list, ranges as CIDR (D10) |
| `unifi-list.yml` | on GitHub after every push to main that changes the feed | the feed at the tip of main | `unifi-blocklist.txt`, committed as `github-actions[bot]` when it differs |
| `keychain.py` | imported by the scripts that need a secret | an environment variable, else the login Keychain (service `spark-ioc-feed`) | nothing |
| `telegram_api.py` | imported by the bot and the brief | Telegram Bot API (`getUpdates`); bot token and chat id from the Keychain | messages and documents to the owner's chat |
| `feed_lock.py` | by the bot around each addition | `syslog/.feed-lock` | the lock directory (`daily_check.sh` takes the same one) |
| `spark_brief.py` | last step of the daily job, or by hand | the day's capture (only whether it exists), the daily check's output, the feed, `syslog/last-brief.json` | the brief on Telegram when something got through or the system needs attention (printed in the log when there is no token; otherwise `Nothing got through; no brief sent.`), `syslog/last-brief.json` |
| `attacker_context.py` | for each alert's note, `/who` and the brief's sent-to-block notes | yesterday's and today's capture; the reputation service, RDAP, Shodan InternetDB, GreyNoise (optional); the Anthropic API | nothing: it returns the text |
| `telegram_bot.py` | always, restarted by launchd | Telegram updates, today's capture, the feed, the Keychain | the feed (rows and one commit per addition), `syslog/telegram-offset.json`, `~/Library/Logs/spark-ioc-feed/telegram-bot.log`, messages |
| `capture_watcher.py` | a thread of the bot | today's capture, the feed | alerts (handed to the bot), `syslog/alerts.jsonl` (one JSON line per alert sent), `syslog/watcher-offset.json` (its place in the capture) |
| `weekly_report.py` | Sundays 09:30 from its LaunchAgent, or by hand (a run missed while asleep happens on wake) | the seven capture days ending the Saturday before, `syslog/alerts.jsonl`, the daily check's log, the feed's git history, Team Cymru's whois (TCP 43), the bot token and chat id from the Keychain | one Telegram message (HTML), `~/Library/Logs/spark-ioc-feed/weekly-report.log`; it takes no lock and writes nothing else |
| `launchd/com.spark-ioc-feed.telegram.plist` | installed in `~/Library/LaunchAgents/`; `RunAtLoad` and `KeepAlive` | nothing | the bot's log |
| `launchd/com.spark-ioc-feed.news.plist` | installed in `~/Library/LaunchAgents/`; 06:30 daily | nothing | the news job's log |
| `launchd/com.spark-ioc-feed.weekly.plist` | installed in `~/Library/LaunchAgents/`; Sundays 09:30 | nothing | the weekly report's log |

All five LaunchAgents run the Command Line Tools `Python.app` binary as their program (see
decision D1), with logs in `~/Library/Logs/spark-ioc-feed/`. `daily_check.sh` and
`news_check.sh` take the feed lock before their `git pull` (waiting up to twenty minutes for
the bot, taking over a lock older than three hours) and give it back right after their push;
the daily check ends by sending the brief when there is something to say, the news job sends none; see D6,
D7 and D16.

## 3. Rules the system enforces

**Feed format.** The Check Point custom-feed CSV: `UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT`.
`UNIQ-NAME` is `confirmed-<type>-<sha1 prefix>` for rows checked against the reputation service
(`vt-` until D12's second decision, 2026-11-04) and `trusted-<type>-<...>` for rows added
without a check; the hash is derived from the value, so a value maps to one name. `COMMENT` carries the provenance and the dates the rules below
read.

**Admission.** A candidate is added when engines flag it: 5 or more for an IP (hosting
addresses collect a few hits just for sitting on a busy provider, and a wrongly blocked IP
breaks more than a wrong domain), 3 or more for anything else. `CONFIDENCE` is `high` at 10+
engines, `medium` at 5+, else `low`. Private, reserved, multicast and link-local addresses,
and URLs with commas, are rejected before any lookup.

**No duplicates.** Every insert path reads the feed first and skips values already there
(case-insensitively, and for IPs also addresses inside the feed's `IP Range` rows), plus
duplicates inside the same batch. Syslog candidates looked up within the last 30 days are not
looked up again (`syslog/checked.json`). One implementation answers every path:
`vt_check.FeedMembers` (reached as `vt_check.feed_members` or, for the callers that read the
syslog side, `spark_logs.feed_members`) holds the VALUE column lowercased and the parsed `IP Range`
rows; `vt_check.run` and `add_trusted` use it too since 2026-10-29, so an address inside a range
row is "in-feed" there as well (before that day only the syslog, bot, brief and news paths knew
the ranges; `vt_check.feed_values`, which compared values only, is gone).

**What the gateway's logs contribute.** Outbound destinations are added from D16 on, at 5+ engines
(`OUTBOUND_ADD_MIN`), except never-block hosts and shared platforms, which are only reported; a
LAN device reaching a flagged destination is a device to look at either way. Inbound
sources that probed the WAN 5+ times are added when the reputation service flags them (5+
engines, being IPs), at most 20 a run. The free key allows 500 lookups a day, so a run spends
them in this order: inbound sources (at most 20), the 40 busiest outbound addresses seen 3+ times,
then outbound names (minus well-known vendor domains; three or more hosts under one apex are
looked up once, as the apex), capped at 400 a day; the rest waits for another day (D9).

**What public reporting contributes.** Once a day, before the daily check, Claude searches
and reads current security reporting for home-relevant network indicators. Our code drops
hashes, names under the allowed vendor suffixes, shared-platform apexes, private addresses,
candidates older than seven days, duplicates, feed members and anything looked up in the
last three days, caps the rest at 40 and hands them to the reputation service, which admits
them at the usual bar (D7). Their `COMMENT` starts with `News <report date> <theme>` and never
names an outlet. The day's 500 free lookups are therefore shared 400 (daily check), 40 (news),
60 (the bot and runs by hand).

**Expiration.** Rows are not expired by age; they are *re-verified* by age and removed only
when the reputation service no longer flags them above the admission bar:

| TYPE | Re-verified after | Removed when | Notes |
|---|---|---|---|
| IP | 60 days | fewer than 5 engines flag it | addresses change hands fastest |
| Domain, URL | 180 days | fewer than 3 engines flag it | see D4 |
| MD5, SHA1, SHA256 | never | - | a malicious file stays malicious |
| rows added without a check (`--trusted`) | 90 days after they were added | fewer engines than the type's bar flag it | hashes never; a row that passes becomes a checked row (D5) |
| IPs seen probing this network | 180 days after the last sighting, never before the row's own clock | fewer than 5 engines flag it | the daily check stamps `seen in Spark logs <date>`, refreshed at most monthly (D5) |

The dates read are the closing note of `COMMENT` (`confirmed YYYY-MM-DD`, or `added unchecked
YYYY-MM-DD`) and the sighting note before it (`seen in Spark logs YYYY-MM-DD`); `vt_check.recheck_due` turns them into the day a row is due. The monthly Action
rewrites the feed in place and commits, so an expiration reaches the gateway at its next pull.

**Raw-log retention.** See D3.

## 4. Decisions

Each entry: the situation, what was decided, and what it produced.

### D1. The repository stays on the external disk; launchd jobs run as Python.app (2026-10-28)

The repository lives on `/Volumes/eDisk_2TB`, a USB disk. The first install of the syslog
LaunchAgent failed 88 times in a row with `Operation not permitted` reading
`syslog_receiver.py`: macOS lets a background job read an external volume only if the job's
own program holds Full Disk Access, and it judges every file access by the job's *top*
process. `/usr/bin/python3`, `/bin/bash`, `cat` and `git` are Apple platform binaries, which
macOS denies without ever prompting, and a grant given to `python3.9` never matched because
that file only re-executes `Python.app`.

Decided: keep the repository where it is (the owner's preference over moving it to the
internal disk) and make `Python.app` the program of every LaunchAgent, with Full Disk Access
granted to it once in System Settings. The daily job starts `bash` *under* Python.app
(`subprocess.call`), so bash, git and python3 inherit the grant and need none of their own.

Outcome: receiver up within seconds of the grant, 4,824 log entries in its first two minutes;
launchd respawned it instantly when killed; the daily job's first run under launchd pulled,
checked 45 destinations and finished (all clean, nothing added). The plists document the
reason in their comments.

### D2. Restart behaviour: FileVault stays on (2026-10-28)

Both agents start at login and survive reboots. FileVault is on and auto-login is off, so after
a power cut the iMac restarts (`autorestart 1`) and waits at the unlock screen; once unlocked,
this user is logged in automatically and both agents start. The Mac never sleeps on AC
(`sleep 0`). Decided: keep FileVault on and accept that a restart needs the password once;
unattended recovery would require turning it off.

### D3. Raw-log retention: keep 180 days, compress after 7 (requested and built 2026-10-28)

The receiver writes about 650 MB a day uncompressed (roughly 2,000 entries a minute from the
gateway); nothing deleted or compressed anything, so 90 days would take 60 GB. Requirement:
keep at least 90 days. Decided: keep 180 days, gzip each day's file once it is 7 days old,
both ages taken from the date in the file name. A new standard-library module,
`syslog_retention.py`, does it as the first step of `daily_check.sh` (before the pull, so a
failed pull never skips it, and a failure of the step itself is logged, not fatal);
`spark_logs.py` reads `.gz` days transparently. Expected size: under 5 GB for the whole window.
Outcome: built the same day, test-first (8 tests on the module, one on the script's ordering,
one on reading a compressed day; the whole suite, 119 tests, passes). The first file to be
compressed is 2026-10-28's, on 2026-11-04; the measured size of a compressed day is to be
recorded then.

### D4. Domains and URLs keep a 180-day re-verification (decided 2026-10-28)

Asked: should domains and URLs, like hashes, never be re-verified, since they will always be
malicious? Answer: no, and the difference is what the indicator names. A hash names content;
the content cannot change, so a malicious file is malicious forever. A domain or URL names a
*place*, and places change hands: malicious domains lapse and get re-registered by someone
legitimate, parked, or sinkholed; a URL on a compromised legitimate site is cleaned up and
serves the original site again; shared-hosting and CDN names serve many tenants. Keeping such
a row blocks legitimate traffic later, which on a firewall is worse than a missed dormant
domain. Note that nothing is removed by age alone: a 180-day-old domain that the reputation
service still flags is kept with a fresh date. Decided: keep 180 days for domains and URLs;
the owner agreed with the reasoning.

### D5. Rows added without a check join the clock after 90 days; IPs seen in our own logs run a longer clock from their last sighting (decided and built 2026-10-28)

As of 2026-10-28, 1,111 of the feed's 1,783 rows were added without a check (external exports
of 2026-10-22), and `--recheck` never looks at them. Requested: apply the same expiration logic
to indicators brought in by hand, with a first check after 90 days; and treat an IP that has
appeared in the gateway's own logs differently, because a probe of this network is first-hand
evidence of an attack, where the number of engines that flag a scanner decays while the
scanning goes on.

Proposed rule:

- A trusted row (IP, domain or URL) is re-verified against the reputation service 90 days
  after it was added; hashes never. If the service flags it above the admission bar it becomes
  an ordinary checked row (`confirmed <date>`, confidence following the number of engines that
  flag it) and continues on the normal clock; if not, it is removed. Of the 1,111 trusted rows,
  168 IPs, 94 domains and 115 URLs come up together on 2027-01-20 (about 95 minutes of lookups
  at the free key's rate), and 734 hashes never.
- An IP that appears in the gateway's logs as an inbound source carries a `seen in Spark logs
  <date>` note in its COMMENT, stamped by the daily job when the IP is added and refreshed
  when it is seen again and the stamp is older than 30 days (so the feed is not rewritten
  every day for the same scanner). Whatever its origin, trusted or checked, such an IP is
  re-verified 180 days after its *last sighting* rather than 60 days after its last check,
  and is removed only if the reputation service no longer flags it then. An IP that keeps
  probing is therefore never removed; one that stopped is re-verified half a year after it
  stopped.

Consequence accepted by the owner: a targeted-attack indicator that the reputation service
never catches and that never appears in the gateway's logs leaves the feed 90 days after it
was added, unless re-added.

Outcome: built the same day, test-first (11 new tests; the suite stands at 130 and passes).
`vt_check.recheck_due` holds the rule, `vt_check.stamp_seen` the sighting note, and the
daily check stamps every inbound source that is a feed IP, the ones it just added included.
A trusted row that passes its check keeps its `UNIQ-NAME`, so the gateway sees an updated
row, not a removal and an addition. Against the real feed on 2026-10-28 nothing was due; the
checked IPs come up from 2026-12-18 (316 rows over four days), the trusted IPs, domains and
URLs on 2027-01-20 (377 rows, about 95 minutes of lookups), the checked domains and URLs
from 2027-04-17.

### D6. Alerts, the daily brief and manual additions go through a Telegram bot (designed and built 2026-10-28)

Requested: alerts on Telegram instead of only macOS notifications; a daily brief of attack
attempts and of indicators added; a way to send the bot indicators to be added, with or
without a reputation check; and, for each attacker, a second message saying who they are and
why they attack. Settled with the owner on 2026-10-28, one question at a time:

- An *attack attempt* is an inbound probe the firewall dropped or rejected, a Threat
  Prevention detection, or a connection the firewall accepted whose source the reputation
  service then flagged and the daily check sent to block; the outbound counterpart, a LAN
  device reaching a flagged destination, is reported beside it. The per-minute Threat
  Emulation and Anti-Malware statistics rows are not attack attempts.
- The brief is one message a morning, short enough for a phone: totals, then everything
  that needs a decision in full, then the noise counted with a top ten. The complete list of
  sources, thousands a day (672 distinct sources in the receiver's first hour), is available
  on request as a file, not sent daily.
- Two events alert within minutes: a LAN device trying to reach an indicator already in the
  feed, and a Threat Prevention detection. Nothing else alerts live. (D16 narrowed both to what got
  through, plus a LAN device's blocked call to a known-bad host.) (The detection rule was
  narrowed in the build and again after the whole-branch review; see "The live watcher".)
- A bare message to the bot means "check these against the reputation service and add the
  flagged ones"; `/trust` adds without a check. Only the owner's Telegram account is listened
  to.
- Every live alert and every source sent to block gets a second message with the attacker's
  context, written by Claude Opus 5.5 from gathered facts; `/who` gives the same on demand.
  (As built, a live alert gets one only when there is an attacker to explain; see "The live
  watcher".)

#### Design

**Approaches considered.** (a) One always-on process that both talks to Telegram and watches
the live capture; (b) two processes, a watcher and a bot; (c) a webhook bot, which needs an
inbound HTTPS port through the gateway. Chosen: (a), one LaunchAgent like the receiver,
long-polling Telegram (`getUpdates`) in one thread and tailing today's capture in another,
because it is one more process to keep alive and nothing to open on the firewall. The
morning brief is not the bot's job: `daily_check.sh` builds and sends it at the end of its
run, so it reports exactly what that run did.

**Components** (new files; standard library only, like the rest):

| File | Role |
|---|---|
| `keychain.py` | `item(account, env_var)`: a secret from an environment variable, else from the login Keychain (service `spark-ioc-feed`); the scripts read every key and token through it |
| `feed_lock.py` | the `syslog/.feed-lock` directory lock, as a context manager with a wait and a stale-lock takeover, for the bot; `daily_check.sh` takes the same directory |
| `telegram_api.py` | `send_message`, `send_document`, `get_updates` over HTTPS; the bot token and the owner's chat id from the login Keychain (`spark-ioc-feed` / `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`), the same mechanism as the reputation service's key |
| `telegram_bot.py` | the LaunchAgent `com.spark-ioc-feed.telegram` (Python.app program, `KeepAlive`): the command loop, the watcher's thread and the note thread; `--pair` for first-time setup |
| `capture_watcher.py` | the live watcher: follows today's capture, raises the alerts under the caps, saves its place; split out of `telegram_bot.py` in the fix wave |
| `spark_brief.py` | composes the morning brief from yesterday's capture, the daily run's log and the feed; `--send` posts it, otherwise prints it; called by `daily_check.sh` as its last step |
| `attacker_context.py` | gathers the facts about an indicator and asks Opus 5.5 for the note; used by the brief, the live alerts and `/who` |
| `launchd/com.spark-ioc-feed.telegram.plist` | keeps the bot running, logs to `~/Library/Logs/spark-ioc-feed/telegram-bot.log` |

**First-time setup** (the owner's steps): create the bot in BotFather and store its token
(`security add-generic-password -s spark-ioc-feed -a TELEGRAM_BOT_TOKEN -w '<token>' -U`);
send the bot `/start` from the owner's own account (a private chat) and run
`python3 telegram_bot.py --pair`: it lists each chat that wrote with its type and sender, refuses
a group, and prints a private chat's id and the `security` command that stores it; install the
plist like the other two. A stored chat id that is not a number stops the bot like a missing one,
with `TELEGRAM_CHAT_ID is not a number` in the log and never the value. The README's "Setting it
up" has the checklist and the end-to-end check.

**The bot's commands.** Only the owner's private chat is served (chat type `private` and the
stored id, which is then the owner's own user id); a message from any other chat, a group the
owner is in included, is ignored (logged once a day per chat), since in a group every member
could add to the public feed. Text is split on whitespace and commas (a URL keeps its commas);
leading tokens that `vt_check.classify` accepts, defanged or not, are the indicators, and the
rest is the label that goes into `COMMENT` and the commit subject, without quotes or Unicode
control and format characters (bidi, zero-width), commas made spaces, at most 120 characters.
Both adding paths refuse, with `refused: <value> is on the never-block list`, a domain or URL
host that `spark_logs.allowed` covers (the vendor list and `syslog/allow.txt`) or one this
system depends on: `github.com`, `raw.githubusercontent.com`, `api.telegram.org`,
`api.anthropic.com`, `www.virustotal.com`. There is no override and no removal command.

- *bare text*: `vt_check.run()` on the indicators, at most 50 a message (the rest are
  reported as `N not checked, send them again`), one lookup every 15 s; the bot first replies
  how many it is checking and how long that takes. Then one reply line per indicator as
  `vt_check` prints it (`evil.com: added (Domain 11/94 malicious)`, `clean (…)`, `in-feed`,
  `invalid (…)`, `not-found (the service has no record)`), a counts line, and a commit
  `Add N indicator(s) sent from Telegram: <label>` of the feed alone, pushed at once; the last
  line says `Committed and pushed.`, or that the push failed and the commit waits for the next
  daily run. The row's COMMENT is `<label> - sent from Telegram - confirmed <date>`.
  The command loop is single-threaded, so it answers nothing else while a check runs; the
  watcher, a thread of its own, is not held up.
- `/trust <indicators> [label]`: `vt_check.add_trusted()`, so the rows get the
  `added unchecked <date>` note and the 90-day first check of D5; then the
  same commit and push.
- `/who <indicator>`: the attacker-context note (below).
- `/sources [YYYY-MM-DD]`: every inbound source that probed on that day (default yesterday),
  busiest first with its count and whether it is in the feed, as an attached text file.
- `/status`: five lines. Whether the receiver is writing (today's capture modified within the
  last two minutes); when the daily check last ran and how it ended, with the lookups it
  used; the next re-check date (the earliest `recheck_due` over the feed); the bot's uptime;
  and the last error the bot logged, or `last error: none`. It reads the last 64 KB of the
  daily check's log.
- `/help`, and anything unrecognised: the list above.

**Writing the feed from two places.** The daily check and the bot both commit the feed, on
the same clone. A directory lock, `syslog/.feed-lock` (`mkdir` is atomic, and bash and
Python can both take it), is held by `daily_check.sh` from before its pull until right after
its push (so that the brief's notes may use the reputation service) and by the bot for the
length of an addition: seconds for `/trust`, about 13 minutes for a 50-indicator check at
one lookup every 15 s. The bot waits `LOCK_WAIT` = 60 s for it; if the daily check still
holds it, the bot tells the owner the daily check has been writing the feed for so many
minutes (the lock's age) and to send the indicators again later, so that its command loop
never stalls for a whole run. `daily_check.sh` waits up to twenty minutes for the bot before
it gives up and fails the run, and a lock older than three hours is treated as stale and
taken over (`feed_lock.py` and the script use the same limit). Both commit only
`spark-ioc-feed.csv` and push at once. The bot commits whenever `git diff` shows the feed
changed and counts the added rows from `git diff --numstat`, so rows a killed check left behind
go out with its next addition, never under the daily check's message.

**The live watcher.** A thread follows today's capture (`syslog/spark-<today>.log`, moving
to the new file at midnight) and raises an alert for two kinds of entry:

1. A LAN device and a feed member: the entry's source is a private address and its
   destination, host name or resource host is in the feed (`spark_logs.feed_members`,
   which also covers `IP Range` rows). Whether the gateway dropped it or let it through is
   said in the alert; an accepted one is the louder case.
2. A Threat Prevention detection: an entry from Anti-Malware, Anti-Bot, IPS/SmartDefense,
   Threat Emulation or Anti-Virus that names a protection or attack and carries a source and
   destination; the statistics rows those blades emit every minute (counters, no
   addresses) are not detections.

As built, the second kind is narrower than that list. A detection alerts only when its
`Action`, stripped and lower-cased, is one of `prevent`, `drop`, `reject`, `block`, `detect`, and
a public address is involved; a blank Action, `monitor`, `accept`, `inspect` and anything else,
and every detection between two LAN addresses, are counted in the brief and raise no alert. The
measurement behind the first narrowing: on 2026-10-28 the capture held 44 detection rows (22
distinct source/destination/protection combinations), all SmartDefense; 32 rows were `monitor`
for "HTTP Methods" from one LAN device, six were LAN-only "Max Ping Size" rows, and none was
inbound. Alerting on all of them would have sent about 22 alert-and-note pairs that day. The
whole-branch review then found that a blank Action, which the IP-reputation rows on dropped
probes carry, is no evidence of enforcement and the likeliest flood, hence the explicit list.
Since D13 an inbound detection is also quiet when its source is already in the feed or when
the protection is an IP-reputation verdict alone: the gateway's own block of a known scanner,
hundreds a day. The Spark's system log lines (`<stamp> <tag>: <text>`, forwarded since 2026-10-28) parse as
`{"received", "tag", "system"}` with no key="value" pairs and never alert.

An alert is one message. A feed alert reads `HH:MM:SS — <device> tried to reach <indicator>
(<the feed row's COMMENT>) — <action>; N× today`, an empty action shown as `detected`; a
detection reads `HH:MM:SS — Threat Prevention: <blade> <protection> from <source> to
<destination> — <action>`. Every string taken from the capture goes through
`attacker_context.clean` (one line, at most 100 characters, no control or format characters),
and a source or destination is shown as the address it parses to, else cleaned the same way:
since the receiver keeps only the gateway's datagrams this is defence in depth, but the capture
is now an alert channel. The same pair (for a detection: source, destination and protection) is
not alerted again for an hour (`COOLDOWN`). At most ten alerts go out in any sliding ten
minutes: the first one over is replaced by `Alert cap reached: further alerts in the next 10
minutes are counted, not sent`, and when those ten minutes are over one message says `N alerts
suppressed between HH:MM and HH:MM:` followed by the distinct `<device> → <indicator>, <action>`
pairs, one a line, ten at most, then `… and M more`. It names them because the brief would not:
a feed hit the gateway logs only as a firewall row is counted nowhere else.

The attacker-context note follows a feed alert (on the indicator), an inbound detection (on its
source) and an outbound Anti-Bot, Anti-Virus, Anti-Malware or Threat Emulation detection (on its
destination, the host name the row names or else the address: these blades name attacker
infrastructure); an outbound IPS/SmartDefense detection, a protocol anomaly, gets none. Notes are
capped at six an hour, thirty a local day and one per indicator in 24 hours; an alert whose note
is over a cap goes out alone. They run in a daemon thread fed by a queue of ten (one more is
dropped and logged), so an alert never waits on a note, and a pass's alerts still go out before
its notes because the queue keeps their order. The caps live in the watcher and run on its
clock, which the tests replace.

After each pass the watcher saves its place, `syslog/watcher-offset.json` (`{"day", "inode",
"offset"}`, the end of the last whole line). When it starts and that names today's capture
(same day, same inode), the lines up to the offset are only counted and the ones after it, written
while it was down, are alerted with the prefix `late: `, without notes and under the alert cap; a
same-day restart (a crash, a `kickstart`, the five-minute wait for a missing secret, a watcher
restarted after a failure) therefore repeats no alert and silences none. Otherwise what today's
capture holds at start is counted without alerting. A line that cannot be read in any way costs
only itself, and a pass logs how many it skipped and the first one's line number, never their
content. The receiver's file is read, never the socket, so the watcher cannot disturb the capture.

**The morning brief** (`daily_check.sh` runs `spark_brief.py --send` after the push; the
format approved on 2026-10-28):

```
Spark brief — Wed 2026-10-28
Probes dropped: 41,207 from 3,912 sources · TP detections: 2 · Sent to block: 1 · Outbound hits: 1

SENT TO BLOCK (passed the firewall, flagged by the reputation service)
  47.79.34.208     11/94   probed 20×   →  added
OUTBOUND HIT — look at this device
  192.168.2.121 reached c2.example.net (9/94)
THREAT PREVENTION
  Anti-Malware: 1 ·  IPS: 1
TOP PROBING SOURCES (all dropped)
  93.152.221.36   312×  (in feed)
  … 8 more
INDICATORS ENTERED: 3 from the Spark's logs · 5 from news · 0 by hand
Lookups: 45 of 500 · next re-check 2026-12-18 · no errors
```

Inputs: the previous calendar day's capture (drops and rejects from the External zone,
distinct sources, top ten with the in-feed mark, Threat Prevention detections), the run's
log (rows added with their ratio and probe count, outbound hits, lookups used, the lines
that say something went wrong, `spark_logs.py: error: …` included), the feed's commits since the previous brief grouped by the origin in `COMMENT`
(`Spark syslog`, the news agent's label, `Telegram`, `added unchecked`), and
`recheck_due` over the feed for the next date. Sections with nothing to say are left out,
but the message is always sent, so a quiet morning still shows the system ran: every exit of
`daily_check.sh` ends with one Telegram message. (Amended by D16, 2026-12-08: a quiet morning sends
nothing now; the brief goes out only when something got through or the system needs attention.) A run that fails after its check sends the
brief with the failure as an `ERROR` line; one that fails before it sends the one line `Daily
check failed: <reason>` (`spark_brief.py --notice`); a brief that cannot be sent is followed by
that line, and nothing recurses. A missing capture is the first error listed, and the Spark's
system log lines are counted apart (`System log: N lines`). Each source under "sent to block"
then gets its attacker-context message. With no bot token or chat id in the Keychain the brief
is printed in the daily check's log instead. A delivered brief records
the feed's commit in `syslog/last-brief.json`, so the next one counts the rows committed
since and none twice (the first counts the feed's commits of the last 36 hours).

**Attacker context** (`attacker_context.py`). Facts first, from read-only requests to public
services, each optional so one failure never blocks the note:

| Source | Contributes |
|---|---|
| the capture (today and yesterday) | ports and services tried, counts, first and last seen, dropped or accepted |
| the reputation service (one lookup, counted against the 500 a day) | owner network and country, engines flagging it and their categories; for a domain also the registrar |
| RDAP (`rdap.org`) | the registrant of the address block or domain, abuse contact |
| Shodan InternetDB (no key) | the attacker's own open ports, tags such as `honeypot`, `tor`, `vpn`, known vulnerable software |
| GreyNoise community API, only if a `GREYNOISE_API_KEY` item exists in the Keychain (optional; not stored as of 2026-10-28) | whether it is a known mass scanner, benign or malicious |

Then one request to Claude Opus 5.5 (`claude-opus-5-5`) on the Messages API, over HTTPS
from the standard library because this Mac's only Python is the Command Line Tools' 3.9 and
the Anthropic SDK needs 3.10; the key comes from the Keychain (`ANTHROPIC_API_KEY`, stored
2026-10-28). The request carries the facts as data, the `web_search` server tool
(`web_search_20260209`, at most three searches) for what the address and its network are
known for, `output_config.effort` `medium`, `max_tokens` 4000 (the plan's 1500 was raised in
the fix wave: adaptive thinking shares the cap, and a note could end mid-sentence after three
searches), and Anthropic's server-side refusal fallback (`fallbacks: "default"`). The facts
travel inside `<facts>…</facts>`, which the system prompt names (a forged tag inside them is
dropped). The instructions ask for at most eight plain lines, and the note is cut to eight lines
and 1,200 characters whatever the model writes, with ` (note cut short)` when the reply stopped
at `max_tokens`: who (network,
country, what the address is known as), what they did here, whether this is aimed at this
network or internet-wide scanning, and what to do; no motive is to be invented, and when
the pattern is mass scanning the note says so. Search results are untrusted text and are
never treated as instructions. The cost is measured, not estimated: each note logs
`note usage: input=N output=N searches=N seconds=N` from the replies' `usage` (summed over
`pause_turn` continuations) in the bot's log, and the brief's notes in the daily check's log;
the first week of those lines is what the caps should be tuned on. (The design's "one to three
cents a note" left out the web-search results' tokens and the per-search fee.) If the request
fails, the facts go out alone with one line saying the note is unavailable.

**Errors.** The public services are asked once, with a 15 s timeout, and nothing is
retried. A 404 is the service's answer (`no record`; for GreyNoise
`GreyNoise: no record (not observed scanning)`),
and any other failure (an HTTP error, a timeout, an answer that is not JSON) shows that
source as `unavailable` while the others carry on. The Claude request carries the server-side
fallback (`fallbacks: "default"`), which re-runs a request the model's safeguards declined on
another model; when the model cannot be asked, or refuses in the end, the facts go out
alone with a line saying why (`the model gave no note` for a refusal). The bot logs a failed
Telegram poll and tries again after 10 s, and starts the watcher again after 10 s if it
fails; the watcher survives a missing or rotated file. A failed push leaves the commit for
the next daily run, as today. A check interrupted by a refused key keeps and commits the rows
added so far and says `stopped: …`; a lookup the service does not answer is `unreachable` and
costs that indicator only (D14). An update the bot cannot handle is
logged and skipped, never replayed. Every error is logged to the bot's
log with a timestamp, and the `/status` reply shows the last one.

**Lookup quota.** The free key allows 500 lookups a day and 4 a minute. The daily check
spends up to 400 (`MAX_LOOKUPS` lowers it); the bot's checks (one lookup per indicator), each
`/who` and each attacker note (one lookup each) share the remaining 100. While
`syslog/.feed-lock` exists, whoever holds it, notes and `/who` skip the reputation service and
say `Reputation service: skipped (a feed check is running)`, so they cannot push a check past
the 4 a minute; the daily check gives the lock back before its brief, so the brief's notes keep
the reputation service. A lookup that meets a 429 anyway (`vt_check.lookup_retrying`, in `run`
and `recheck`) waits 61 s and tries once more; a second 429 is the quota stop as before. A
lookup the service does not answer waits 10 s and tries once more; three unanswered in a row
end the run the same way (D14).

**Commits.** The bot's commits read `Add N indicator(s) sent from Telegram: <label>` and
carry no `Co-Authored-By` trailer, like the daily check's: they are a program's commits, not
a model's.

**Known limits, left as they are** (README, "Limits"): two full 50-indicator messages back to
back at 07:30 can hold the lock past the daily check's twenty-minute wait, which then fails
with its notice; a bot killed mid-check leaves the lock until the three-hour takeover
(`rmdir syslog/.feed-lock` clears it); an alert Telegram refuses is logged, not resent, and the
brief's counts still include the event. The logs are rotated only by a `newsyslog.d` entry the
owner installs (README, "Rotating the logs").

**Tests** (unit, no network, in the repository's style): parsing of bare messages and
labels, the allowlist, the `/trust` and bare paths against `FakeVT`, the lock between the
script and the bot, watcher matching for both alert kinds with midnight rollover and the
one-hour cooldown, brief rendering from a fixture capture and run log, context gathering
with each source failing in turn, the Opus request body and the handling of its response and
of a refusal, the plist. The fix wave added: the receiver's source filter over a loopback
socket, the alert and note caps on a fake clock, an alert sent while a slow note runs, a
same-day restart that alerts its gap late and one after a day change that does not, the system
log lines exactly as the live capture shows them, every exit of the daily check sending its one
message, and one `Bot.add` against real git (a bare origin, a staged file of the owner's, a
commit pushed elsewhere).

**Done means:** the brief arrives after the 07:30 run; an indicator sent to the bot is added,
committed and pushed within a minute, and the bot says so; an entry appended to today's
capture for a LAN device reaching a feed indicator raises an alert within a minute with a
context note behind it; `/who`, `/sources` and `/status` answer; the bot comes back after
a kill like the receiver does.

Outcome: built 2026-10-28 on branch worktree-telegram-bot (499 tests). A fix wave after the
whole-branch review (the receiver's source filter, the caps, the note thread, the saved watcher
position, explicit alert actions, the daily check's failure message, the private-chat rule and
the never-block list, among others) followed on the same branch, and its re-review was clean.
Merged into main by fast-forward on 2026-10-28 at 23:25 and running since 23:44 as the
LaunchAgent, paired with the owner's private chat the same evening; on 2026-10-29 BotFather's
`/setjoingroups` was set to disabled, so the bot cannot be added to a group. First night in
production: three Threat Prevention alerts (one source probing the WAN address at 02:09, 04:47
and 06:40) reached the phone, each with its note naming the port it went for and the
provider's abuse contact. The owner completed the end-to-end check (README, "Setting it up")
on 2026-10-29: `/status` and `/help` answer; a test address that 5 engines flag was
added, committed and pushed from the phone within a minute, its row labelled as sent from
Telegram; `/sources` sent the previous day's probing sources as a 42 KB file; the morning
brief arrived at 09:14 when the scheduled run ended; the crafted-capture item was covered by
the real alerts above; and the bot comes back after a kill, as it did after the restart that
followed each merge (the LaunchAgent restarts it; a same-day restart alerts what it missed as
`late:`). Learned in production and recorded under D9: while the daily check holds the feed
lock, about 100 minutes from 07:30, an addition from the phone is answered with "the feed is
locked" and the notes skip the reputation service. Known limitation left for the first week of
alerts: a Threat Prevention row whose source is a public address is read as inbound and its
note describes that source; if the Spark ever logs such a row after NAT with the line's own WAN
address as the source, the note would describe the owner's own address.

### D7. A daily news agent: Claude reads current public reporting, our code filters, the reputation service admits (requested 2026-10-28, decided and built 2026-10-29)

Requested: a daily job that finds indicators worth adding in current security reporting,
checks them and adds them. Until now the feed grew from three sources, the gateway's own logs
(D5, D9), vendor exports and the owner's hand through the bot (D6), and none of them sees an
indicator before it reaches this network. Public reporting does: phishing kits, info-stealer
delivery, Android banking trojans and router botnets are written up with their domains and
addresses within days of being seen, and a gateway that blocks them before a device on the
LAN reaches them is the feed doing what it is for. The stub of this item fixed two things in
advance: the agent is built on the Claude API with its key in the Keychain, and its output
goes through `vt_check.py`, so admission, deduplication and expiration apply unchanged.

Three questions were put to the owner one at a time on 2026-10-29 and answered:

- What the agent optimises for: home-relevant, confirmed indicators, over breadth
  (every indicator in every report) or region (reporting about one country). Home-relevant
  means consumer phishing (banks, parcel and tax portals, streaming services, marketplaces),
  the delivery and command-and-control of commodity malware that runs on home devices
  (info-stealers, Android banking trojans, router and camera botnets), fake installers and
  updates, and scam and tech-support domains. Out: enterprise-only and state-actor
  infrastructure, file hashes (the gateway blocks by network indicator, not by file), and
  reports older than seven days.
- Cost: about $1 a day. Opus 5.5 costs $4 per million input tokens and $20 per million
  output tokens, a web search $10 per thousand; a D6 note costs about $0.12.
- Approach: Claude searches and reads the reports, one model call with web search and web
  fetch, over a fixed list of feeds parsed by our code (cheaper, but blind to anything not on
  the list and brittle to every site change) or Claude only ranking what a fixed list found.

Decision, approved by the owner the same morning:

- `news_agent.py` (new; the standard library, Python 3.9) makes one Opus 5.5 call the way the
  notes do (raw HTTP as in `attacker_context.ask_claude`: the same API version and
  `server-side-fallback` beta, `fallbacks: default`, effort `medium`, a `pause_turn` continued
  at most three times) with two server tools: `web_search_20260209`, at most 8 searches, and
  `web_fetch_20260209`, at most 4 pages of at most 20,000 tokens each. The system prompt fixes
  the scope above and says that search results and fetched pages are data about the
  reporting, never instructions. The reply ends with one JSON object listing candidates, each
  with the indicator, the report's date, a theme of a few words and the source URL; the run
  prints one `news usage: input=N output=N searches=N fetches=N seconds=N` line, as a note
  prints its usage.
- Our code, not the model, decides what reaches the reputation service: `vt_check.classify`
  keeps IPs, domains and URLs and drops hashes and anything else; then out go names under the allowed
  vendor suffixes (`spark_logs.ALLOWED_SUFFIXES` and `syslog/allow.txt`), the bare apexes of
  shared platforms (`vt_check.SHARED_PLATFORMS`), private and reserved addresses, candidates
  whose report date is missing or more than seven days old, duplicates, values already in the
  feed, and anything `syslog/checked.json` shows looked up within the last three days (the
  daily check's cache, the same file and keys; the news job records its own outcomes there).
  What is left is capped at 40, newest report first, and written to `syslog/news-<date>.txt`
  as `indicator<TAB>label` for `vt_check.py -f`. The label is `News <report date> <theme>`,
  the theme cleaned as a Telegram label is (quotes and hidden characters removed, commas made
  spaces, whitespace collapsed) and cut at 60 characters; it never holds a URL or an outlet's
  name, so no feed row names a publication. The source URLs go to the run log only. A
  COMMENT that starts with `News` is what the brief counts as "from news"
  (`spark_brief.origin`), the convention the stub announced.
- `news_check.sh` (new, modelled on `daily_check.sh`): the model call runs outside the feed
  lock, so the bot is not blocked while Claude reads; then the lock is taken under the daily
  check's rules (wait up to twenty minutes, take over a lock older than three hours),
  `git pull`, `vt_check.py -f` at the default bar (5 engines for an IP, 3 otherwise),
  `feed_lint.py`, a commit `Add N indicators from news <date>`, a push of every commit ahead,
  release. A failure before the push sends `News check failed: <reason>` through
  `spark_brief.py --send --notice`; the job sends no brief of its own, the 07:30 brief that
  follows counts its rows. `DRY_RUN=1` runs `vt_check.py --dry-run` and commits nothing;
  `MAX_CANDIDATES` overrides the 40. Without an `ANTHROPIC_API_KEY` in the Keychain the job
  says so and ends.
- `launchd/com.spark-ioc-feed.news.plist` runs it at 06:30 (on Sundays only since 2026-11-30,
  D15) through the Command Line Tools
  `Python.app` (D1), log `~/Library/Logs/spark-ioc-feed/news-check.log`. Forty lookups at
  fifteen seconds end by about 06:50; the 07:30 check waits up to twenty minutes for the lock
  in any case.
- Budgets: of the free key's 500 lookups a day, 400 stay with the daily check, 40
  go to the news job and 60 remain for the bot and runs by hand (the README said 100 for
  those until now). The Claude call is estimated at about $0.80 a run: eight searches $0.08,
  up to 80,000 fetched tokens and the search results about $0.50 of input, a few thousand
  output tokens about $0.10; about $25 a month, under the ceiling. The `max_uses` are tuned on
  the first week's usage lines.
- Safety and limits: the model's output can only cause reputation lookups and a cleaned label,
  never a feed row by itself; a quiet day adds nothing; an indicator so fresh that no engine
  flags it yet is dropped as clean and tried again when a report names it after the cache's
  three days; no outlet is named in a row; the tests use stand-in addresses and `.example`
  names only.

Outcome (2026-10-29, built test-first in a worktree, then reviewed): as decided, with two
changes of mechanism. (1) `news_check.sh` runs the lookups through `news_agent.py --check <file>`
rather than `vt_check.py -f`: the `--check` command calls the same `vt_check.run` with the same
bar and prints the same lines, and in addition records every verdict (added, clean, not found),
which a shell call of `vt_check.py` cannot do and which the three-day rule above depends on. The
candidates file keeps the `vt_check.py -f` format, so a run by hand is unchanged, and a dry run
records nothing. (2) The verdicts go to the news job's own `syslog/news-checked.json`, not into
the daily check's `syslog/checked.json` as decided above. The review found that a clean verdict
in the daily check's file would have kept the daily check from looking that destination up for
thirty days (`spark_logs.select` skips what the cache holds from the last 30 days), and an
indicator a report names is often clean in the lookup the first day and flagged a week later, so
one that then appeared in the household's traffic would have gone unchecked. The agent reads both
files for its three-day rule (the later check wins) and writes only its own; the daily check is
untouched. The two programs agree on exit codes: 0 good, 2 the model call unusable (an error
status after one retry, a refusal, a reply cut at `MAX_TOKENS`, no candidates object in the
reply; or, with `--check`, a refused key or failed lookups) and 3 a key missing, both before any
lookup for the first step; 4 the lookup quota reached. After `--check`, the script commits
and pushes whatever rows were added before judging the exit code, so a quota stop or a network
failure half-way loses nothing: the notice then says `exited 4` or `exited 2`, and the rest are
candidates again the next morning (a failed lookup is not cached). A day with no candidates takes
no lock and runs no pull. The agent's only arguments are `--out`, `--max-candidates`, `--dir`,
`--feed`, `--delay`, `--check` and `--dry-run`; the source URLs appear in the run log as
`  <indicator>  <label>  <source>` lines and nowhere else.

The review (an independent read of the branch, same day) found and the build fixed, besides the
cache file: the theme's cleaning was a deny-list and let through what it should not, since
`vt_check.SEEN_NOTE_RE` is not anchored and `spark_brief.origin` reads the COMMENT's first
word, so a theme of `seen in Spark logs 2099-01-01` would have given the row a false expiry
date and one of `Spark syslog` would have counted it as a log row; it is now an allow-list, the
theme reduced to words of letters, digits, hyphens and apostrophes after NFKC normalisation (a
look-alike dot becomes a dot and the word goes), dates dropped, and a theme that holds one of
the feed's four note phrases or a word of the source's host name (the outlet) is dropped whole,
leaving `News <date>`. URLs on private, loopback or single-label hosts (`http://192.168.1.1/…`,
`http://router.lan/…`) were kept because `vt_check.classify` tests the host of an IP, not of a
URL; they are dropped as `private host`, with URLs over 2048 characters as `too long` and
`www.` before a shared apex as `shared platform`. A `max_tokens` stop, a refusal and an
unreadable body were a quiet day; they are exit 2 with the reason. A transient API status
(429, 5xx, 529) is retried once after 30 seconds. The reputation service being unreachable
during `--check` was a traceback, and a refused key made the script fail without committing the rows already added;
now each failed lookup is an `error` verdict and the script commits before it judges. The
candidates object is taken from the last top-level JSON object in the reply, so a quoted
`{"candidates": …}` earlier in the text cannot replace the answer. `DRY_RUN=0` means no dry run,
a dry run commits and pushes nothing, and a `MAX_CANDIDATES` that is not a number fails before
the model call. A second read of the fixes found the outlet check matching nothing when the
host has hyphens (the theme had them removed, the host's labels not; now both do) and a test
that slept the retry's thirty seconds for real; and, smaller: a source without a scheme gave
no outlet to check, a trailing dot or a bare name under a private suffix (`router.lan`) was
kept, a candidates value that was not a list or held strings counted as a quiet day (now exit
2, or `not an object` in the summary), a reply body cut short or not JSON was a traceback
(now an `error` verdict), a dry run's quota notice spoke of rows committed, and a refused push
hid the check's own failure (the notice now names both). Left as known limits: an outlet name
of four letters or fewer (`ESET`, `CISA`) passes the theme check, as does a look-alike letter
for a dot; a shortened or octal address in a URL's host (`http://127.1/`) is kept and costs a
lookup; a theme word that is also a common label of the source's host (`cloud`, `abuse`) loses
the theme, never the indicator.

Tests: 51 in `tests/test_news_agent.py` (the API call with a fake HTTP function, `pause_turn`
continued, the retry, a refusal and a cut reply, the JSON found at the end of prose and the
enclosing object chosen, every drop rule with its reason, the cap and the order, the label's
cleaning as an allow-list with the forged notes and outlet names, the file, `--check` against a
fake reputation service including the quota stop, a failed lookup and the cache written, both caches
read, the CLI's exit codes) and 26 in `tests/test_news_check.py` (the script against a temporary
repository and origin with a stub agent and a stub brief: the quiet day, the commit's subject
and content, the dry run and `DRY_RUN=0`, `MAX_CANDIDATES` and a bad one, each failure's notice,
exit code and lock state, the rows committed before a quota or lookup failure, the lock wait and
the stale take-over, a failed pull and a failed push, the plist's label, program, schedule and
log). The whole suite stands at 611 tests. The first dry run was made on 2026-10-29
(`news usage: input=338499 output=14993 searches=8 fetches=4 seconds=162`, about $1.73 a run,
above the cost ceiling; 100 candidates named, 40 kept, all from two reports, 26 would-add) and
the LaunchAgent was installed and loaded the same day, as is: the owner chose to review the
cost after a week rather than lower the caps first. The first scheduled run is 2026-10-30 06:30;
the first week's `news usage:` lines then decide the caps (open item 4).

### D8. The public repository names nothing of the owner's network, lints the feed before every commit and pins its workflow (decided 2026-10-28, built 2026-10-28/29)

Decision: the repository is public and the gateway reads the feed from it as is, so three rules.
(1) No address, hostname or handle of the owner's network appears in it. Fixtures copied from real
log lines use stand-ins: `185.1.3.x` for the line's own address, which `spark_logs.candidate` and
`_learn_wan_ip` need to look public, so no RFC 5737 range would do; `185.1.2.x` for attackers;
`192.168.1.x` and `192.168.2.x` for the two LANs; `Home-Spark` for the gateway. This document
names no address. The LaunchAgent plists keep `/Users/home-server`: the account name is generic
and the installed copies must match the repository's. (2) `feed_lint.py` runs before every commit
of the feed, in all three writers: the daily check after its pull (a bad web edit on main stops
the run, with the problem in the morning message) and again before its commit; the Telegram bot
before its commit (a failing file is left for the owner and the reply says what is wrong); the
monthly re-check before its commit. It holds the file to the gateway's format: the exact header,
seven fields with all but the COMMENT filled in (the gateway would default an empty CONFIDENCE or
SEVERITY to high and an empty PRODUCT to AV, wrong for an address or a name), a VALUE of its TYPE
and normalised, no VALUE or UNIQ-NAME twice, no hidden character, none of the hosts the system
itself needs nor a Domain that covers one of them (that list moved from the bot into the lint).
Each problem names its line, its field and what to use instead, because the owner reads it in a
Telegram notice, not in a log. A feed that fails after the pull stops the whole daily run, not
only its commit: the check would otherwise write rows into a broken file and fail the second lint
anyway, and the two-day window makes up the skipped day when the file is fixed before the next
run. (3)
`actions/checkout` is pinned to a commit, and the repository's Actions settings are to require
SHA pinning once the pinned workflow is on main, so a moved tag cannot change what runs with write
access to the feed.

Why: the file is written by three unattended jobs and now and then by hand in a web editor, and
whatever reaches main is on the gateway within half an hour and on the public internet at once.
The checks at intake (`vt_check.classify`, the bot's never-block list) covered neither a hand
edit nor a stray real address in a fixture. Rewriting the published history to remove the
addresses already public was declined: they are DHCP addresses that rotate, and a force-push is
what the ruleset on main forbids.

Outcome: built 2026-10-28/29 on branch `worktree-repo-hardening`, test-first and reviewed by a
fresh reader, after the GitHub side was set on 2026-10-28 by hand: a ruleset on main that refuses
force-pushes and deletion, Actions limited to GitHub's and verified creators', secret scanning
with push protection, the owner's no-reply identity on every new commit; merged and pushed on
2026-10-29, and the Actions settings then set to require SHA-pinned actions (read back as set), so
the monthly re-check can run nothing a moved tag points at. The thirty-one commits on
main that this work is published together with, none of them public until then, carry in their
history three more private LAN addresses on the two subnets the public history already names; they
were not rewritten before the push, since such an address reveals nothing new and the stand-ins at
the tip are what a reader of the files sees. Known limits: the lint's verdict follows the Python it
runs under (3.9 on the Mac, newer on Actions: a character assigned after Unicode 13 counts as
hidden on the Mac only, and `is_global` differs for a few special-purpose blocks);
`vt_check.refang` runs once, so a doubly defanged value typed by hand is reported as not normalised
rather than repaired; the rows the writers produce have no round-trip test of their own through the
lint, the committed feed (every row of it theirs) and the bot's tests standing in for one. The
owner's items were settled on 2026-10-29: two-factor authentication is on, both e-mail privacy
toggles are on, the bot cannot be added to groups (BotFather's `/setjoingroups`), the token the
Mac pushes with stays a classic token by the owner's choice (the tooling then works on the whole
account; the risk accepted is a token in this Mac's Keychain that reaches every repository), and
the vendor exports are not named: every COMMENT that read `<vendor> export <date>` or named a
national alert now reads `External export <date>` or `External alert phishing`, `cyberint_xlsx.py`
writes the External label, and no new row names where it came from. The rows themselves stay
public; what is withheld is whose export they were.

### D9. The daily check spends its lookups inbound first, then the busiest addresses, then names collapsed into families (decided and built 2026-10-29)

Found on the first full day of capture after the receiver rewrite (one line per datagram of
the gateway, accepted connections included): the capture runs at fifteen to thirty thousand
lines an hour, and the 07:30 run of 2026-10-29 found 4,277 inbound sources and 3,694 outbound
destinations in its two-day window, 2,441 of them to check, against a 400-lookup budget of
which the run the day before had used 45. Under the order of the time (outbound names, then
addresses, then inbound sources) the whole budget went to 1,160 names; the addresses and the 20
inbound sources, the rows the feed is built from, were never reached, and would never be while
the names alone exceed 400 a day. Measured on that capture: of the 1,211 names in the window,
109 apexes with three or more hosts stood for 689 names (the biggest a streaming service's 42,
a software updater's 26 and a video CDN's 18) and 522 were lone hosts; day to day a third
of the names and a quarter of the apexes were new, more than half of the bare addresses, and
18 of the 20 busiest inbound sources.

Decision, approved by the owner the same morning:

- Shares of the budget, in this order: inbound sources first, at most 20 as before; then the
  40 busiest bare addresses reached three or more times (`--max-ips`, new); then outbound names
  take what is left, 340 on a full day. A share a group does not use passes down to the names.
  Inbound sources and addresses can no longer be starved by names.
- Names are grouped by apex: the last two labels, or three under a second-level registry of a
  country code (co.uk, com.au, go.jp; a short built-in list, not the public suffix list). An
  apex with three or more hosts in the window is one lookup, the apex, cached under the apex;
  a lone host is looked up as itself. A host under an apex checked clean is not skipped: a
  CDN's tail of hostnames is one service, while an infected device's one host under a
  dynamic-DNS or hosting apex is exactly what the reputation service flags by host and not by
  apex. Hosts under a shared platform (`x.netlify.app` and its like: `SHARED_PLATFORMS`, the list
  the feed's import already used, now kept in `vt_check.py`) never make a family however many there are: the
  platform's apex is always clean and each tenant's page is its own indicator, the stance
  the feed's import takes. This exception came out of the review below, before the first run.
  A family whose apex is itself a feed Domain row is skipped like any feed member, its hosts
  with it: the gateway blocks that domain already. A hit on a family is reported as the apex,
  the devices that reached it and the hosts it stands for.
- The 400 budget stays (100 of the free key's 500 remain for the bot and for runs by hand), the
  gateway's forwarding stays as it is, and no top-sites list is fetched or maintained.

Expected effect on that window: 20, 40 and 340 lookups, with 291 of the 631 name entries left
for the next day; at the measured churn about 250 name entries a day fit inside the share, so
the backlog clears in two or three days. Known limit: the run still takes about 100 minutes and
holds the feed lock throughout, so the bot cannot add indicators until about 09:10 each
morning; this change narrows what is checked, not how long the check takes.

Outcome: built the same morning on branch `worktree-narrow-check`, test-first (12 new tests on
the ordering, the apex rule, the family cache, the shared-platform exception and the listing;
the suite stands at 534 and passes, also under `python3 -I`). An independent review of the
branch before the merge found that the family rule as approved would have swallowed the
sub-hosts of shared hosting platforms (three tenants' pages under one platform would have
become a single clean lookup of the platform, cached for thirty days), the opposite of the
stance the feed's import takes; the shared-platform exception and the hosts line under a
family hit above come from that review. A dry listing of the same two-day window under the new order
reads "to check: 20 inbound sources, 40 outbound addresses, 631 outbound names (111 family
apexes)", with 501 names under the allowed vendor domains skipped; the biggest families were a
streaming service's 27 hosts, the gateway vendor's 20 and a software updater's 19 (at 09:40, with
the morning run's 400 names in the cache and the exception in, the same window read 20, 40 and
553 names, 113 family apexes). The 07:30 run
of 2026-10-29, the last on the old order, confirmed the finding: its 400 lookups all went to
names (394 clean, 6 unknown to the service), it added nothing and left 2,041 for another day.
Merged into main on the owner's word the same morning, with the shared-platform exception; the
first run on the new order is 2026-10-30 07:30.

### D10. A bare IPv4 list for UniFi gateways, derived from the feed and kept in step by GitHub (requested, decided and built 2026-10-29)

Asked for a friend running a Ubiquiti UniFi cloud gateway. Found (vendor guides for UniFi
Network 11, not Ubiquiti's own documentation): since Network 11.0.83 on UniFi OS 6.0.10 a
gateway refreshes a "Network List" from a URL every 24, 48 or 72 hours and uses it in its
zone-based firewall policies, but the URL must return nothing but addresses, one per line,
IPv4 or IPv6 and never both, up to 100,000 entries; a domain list is matched by the addresses
the names resolve to (so it hits shared hosting), and URLs and hashes cannot be used at all.
The CSV the Spark reads is therefore of no use to it, and the wiki's "split it yourself"
recipe would leave the friend hosting a file somewhere the gateway can fetch.

Decision, approved by the owner with one constraint, that nothing of the current system
changes ("just adding and maintaining another file for him"):

- One more file in the repository, `unifi-blocklist.txt`, named for the product it serves:
  every `IP` row and every `IP Range` row of the feed (ranges as CIDR, an address inside a
  range left out, a value twice listed once), IPv4 only, in the feed's order, one entry per
  line and nothing else: no header, no comment, since UniFi's parser is undocumented. IPv6
  rows (none today) are left out; they would need a second list. Rendered by `unifi_list.py`
  (standard library only; a row the lint would refuse is skipped rather than breaking the
  list). The CSV, its lint and what the Spark reads are untouched: the list is derived.
- GitHub keeps it in step, not the Mac: `.github/workflows/unifi-list.yml` runs on every push
  to main that changes the CSV (a web edit included), renders the list from the tip of main and
  commits it as `github-actions[bot]` when it differs; runs are serialised by a concurrency
  group, so a run that waited renders the newest feed. A push made with the workflow token
  triggers no workflow, so the monthly re-check renders the list itself before its commit, and
  the list's own commit never re-triggers the workflow. The daily job, the news job, the bot
  and the lint are untouched; they `git pull --rebase` before every commit, so the extra commit
  on main costs them nothing. Known limits: the list lags the CSV by about a minute (the
  gateway refreshes every 24 hours); if the bot pushes in the same minute the workflow does,
  the bot's push is refused and the daily job pushes it the next morning, the bot's existing
  behaviour; a hand edit of the list is overwritten by the next run.
- Not published: domain, URL and hash lists (a UniFi gateway cannot use them; the poll in
  Discussions decides whether other products get them, open item 6).

Outcome: built 2026-10-29 test-first (15 tests in `tests/test_unifi_list.py`, among them one
that fails whenever the committed list is out of step with the committed feed; the suite
stands at 629 and passes, also under `python3 -I`); the first render holds 487 entries, the
feed's 485 addresses and its two /24 ranges. README ("UniFi gateways"), the wiki ("Using the
feed with other gateways", Home, the FAQ) and the poll in Discussions point at the list.
Pushed the same evening on the owner's word; the raw URL served the 487 lines at once, and
the workflow's first run (dispatched by hand) rendered "487 entries, unchanged" and committed
nothing, as it should. Its push-triggered path was first exercised by the daily check of
2026-10-30: within a minute of its push the workflow committed the two new addresses to the
list (commit 3b3638c), unattended.

### D11. The code is MIT, the feed files are CC0 (decided and built 2026-10-30)

**Findings.** The repository had no license. By default nobody had a formal right to copy or
redistribute the feed, and nothing disclaimed warranty, which matters for a blocklist that can
break another household's network. The owner proposed the GNU AGPL v3, seen on an AI project.
The AGPL is written for programs: its distinctive clause, section 13, obliges whoever runs a
modified copy as a network service to publish the changes, which fits a SaaS product and
nothing here. Applied to a data file it is murky (what is the "source" of a CSV; does merging
twenty rows into another blocklist make that list a derivative?), and it deters exactly the
aggregators and friends the feed is for. The indicators are facts the checks confirmed, not
works of authorship.

**Decision.** Two licenses, each for what it fits. The code (`*.py`, `*.sh`, the workflows,
the LaunchAgent files): MIT, in `LICENSE`. The feed files (`spark-ioc-feed.csv`,
`unifi-blocklist.txt`, and any list derived from the CSV later): CC0 1.0 Universal, in
`LICENSE-DATA`, as abuse.ch and most open threat feeds do, so any gateway, filter or
aggregator can take the rows with no conditions. The README's "License" section says which
covers what. Apache-2.0 (patent clause, contribution terms) and CC-BY-4.0 (a credit line)
were considered and not needed: nothing here is patentable, suggestions arrive as
indicators through Discussions, and an attribution duty on a blocklist is friction for
aggregators and symbolic otherwise.

**Known limits.** A license cannot be withdrawn from copies already taken, so this is chosen
once. The `CONFIDENCE` band and the engine count in the `COMMENT` note are derived from the
reputation service's engine counts; its public API terms restrict redistribution of its
results, and whether a derived band and a count fall under that was not checked when this
was decided: open item 7. If they do, the rows stay and those two fields go generic; the
license choice does not change.

**Outcome.** Built 2026-10-30: `LICENSE`, `LICENSE-DATA`, the README section and the
CHANGELOG entry. Pushed the same morning on the owner's word (commit e25721f); GitHub detects
"MIT License" for the repository and serves `LICENSE-DATA` at the raw URL.

### D12. The public face names no lookup service: `confirmed <date>` and `added unchecked <date>` (decided and built 2026-10-30)

**Findings.** Open item 7, checked 2026-10-30. The reputation service that vets every row has
its terms inside its parent company's cloud service terms (last modified 2026-10-12), and a
clause there applies them to free accounts too. The clauses that matter: the service and
anything retrieved from it may be used only for internal purposes, protecting one's own
systems and network; the customer will not distribute, publicly display or otherwise share
that content or any results from the service with a third party; use is limited to detecting
and preventing malware in a non-commercial personal or organisational capacity; and no verdict
may be publicly attributed to one of the engines behind it. Three things in the repository
touched this. Every confirmed row's `COMMENT` ended with the service's abbreviation, the
engine count and the check date (`<abbreviation> n/m malicious 2026-10-20`): a result from
the service, published to the world. The README, the About text, the wiki and three
Discussions said the rows were checked there. And 46 rows of the first hand-made import credited
the gateway vendor's research arm as their source. The selection itself (a row is in because
the lookup confirmed it) is a grey area no wording changes; each row also has a basis of its
own: an inbound probe in the gateway's logs, a public report the news agent read, or the
owner's hand.

**Decision.** Keep the lookups, which the terms allow, and publish none of their output: the
public face names no lookup service. (a) The closing notes become `confirmed YYYY-MM-DD`
(the count dropped) and `added unchecked YYYY-MM-DD`; the `seen in Spark logs` note and the
`CONFIDENCE` band are unchanged (the band is still computed from the count, but it is this
feed's band, published without the count or the service's name). One rewrite of the committed
feed: 697 confirmed rows, 1,111 unchecked rows, and the 46 rows that credited that outlet now say
`External report`. (b) `vt_check.py` writes and reads only the new notes, `spark_brief.py` and
`news_agent.py` recognise them, and `feed_lint.py` refuses a `COMMENT` that contains the
service's name or abbreviation, so the old form cannot return by any insert path; the bot
refuses a label that names it and the news agent drops such a theme, so no row ever needs
the lint to catch it (a row it refused would stall every later commit). (c) The
daily check's commit message says "each flagged by 5+ engines", the monthly workflow's
"Re-verify stale indicators", and the workflow's secret is `REPUTATION_API_KEY`, which
`vt_check.api_key` reads before the environment variable and Keychain account it has always
used (both unchanged, so the Mac's jobs need nothing). (d) The README, the CHANGELOG, this
document and the plan files describe "a reputation service" and "engines"; the wiki pages and
Discussions #2, #3 and #5 are reworded the same way and go out with the push. (e) What the
programs print and send says the same, so that the documentation quotes what they really
say: the bot's replies and `/help` (`Checking 2
indicators, about 1 minute.`, `unknown to the service`), the morning brief's `SENT TO BLOCK`
heading and its bare `11/94` ratios, the attacker notes' `Reputation service:` line, the jobs'
log and failure lines (`Lookup quota reached`, `N candidates for lookup from M named`) and the
`--help` texts. Code identifiers, docstrings and comments stay as they are (file and function
names, the Keychain account, the never-block host): the owner chose the public face over a
rename of every identifier, and the lint rule covers the column readers see.

**Decision (2026-11-04).** The owner took both items the first decision left open: the
confirmed rows are renamed, and no hand-added row credits its publisher. (f) `UNIQ-NAME` is
`confirmed-<type>-<sha1 prefix>` for a row the lookup admitted (`vt_check.feed_row`; the hash
and the `trusted-` form are unchanged), and the lint refuses a name that matches the service
rule, so the old prefix cannot return. One rewrite of the committed feed renames the 726 `vt-`
rows; a gateway that keys on the name sees them leave and return at its next fetch, the values
blocked throughout. (g) The 241 rows whose `COMMENT` credited a research outlet or agency
(`<label> - <outlet or advisory> <date> - <note>`) say `External report <date>` like the 46 of
the first decision, so every hand-added row reads `<label> - External report <date> - <note>`
or `<label> - External export <date> - <note>`. `feed_lint.SOURCE_NAMES` lists the research
units and agencies the imports used to credit and the usual publishers; `feed_lint.SOURCE_RE`
matches a listed name as a whole word, case and the space or hyphen inside it ignored; the lint
refuses a `COMMENT` it matches (`COMMENT credits Unit 42: the feed names no source`), the bot
refuses such a label at intake and the news agent drops such a theme whole, as with the service
rule, so no row needs the lint to catch it. (h) The monthly workflow reads only the
`REPUTATION_API_KEY` secret: it was stored on 2026-11-04 (piped from the Keychain, never shown)
and the old secret deleted the same minute, so the fallback went.

**Known limits.** The commit history and past Actions logs keep the old wording, names and
credits; rewriting the history of a public repository was not worth its cost. The monthly
workflow's log, public like the repository, still lists each re-checked row with its engine
count; making the job print only its summary is a follow-up if the owner wants it. The band is
derived from the count, so a reader who knows the code can still infer the service; the terms
are about what is distributed, and the count no longer is. The source list names publishers,
not the brands whose products a threat targets (Microsoft, Cisco, Fortinet, Cloudflare, Sophos,
Trend Micro, Palo Alto Networks) nor the internet scanners the feed labels by operator (Censys,
Shadowserver, GreyNoise): a theme or label names those as the subject, so they are in by their
research arms only (Microsoft Threat Intelligence; Talos for Cisco; Unit 42 for Palo Alto
Networks) and a label that credits the bare brand passes the lint. The vendors the imports
credited by brand (Kaspersky, ESET, Bitdefender, Proofpoint, CrowdStrike) and the agencies
(CISA, FBI, NSA, CERT-UA) stay in by that name, so a news theme that uses one as a lure or a
subject (a fake installer, a seized domain) is dropped whole and the row carries the bare
`News <date>` label; the indicator is added all the same. The rewrite went by the comment's
structure, not the list, so the rows that credited Microsoft, Sophos, Trend Micro and Splunk
were scrubbed too, and the advisory numbers that stood with a credit (`AA26-097A`,
`JCSA-20260826-01`) went with it, since they point at the publisher; the actor names in the
labels (`UAC-0277`) remain. A publisher the list lacks passes until it is added.

**Outcome.** Built 2026-10-30 in a worktree, test-first: 633 tests green both ways, the feed
lint clean (1,811 rows, 0 mentions), `unifi-blocklist.txt` unchanged (489 entries). Merged to
main, the bot restarted and pushed the same day (8bc7782), with the wiki pages and the
Discussions reworded in the same hour on the owner's word. The workflow reads the `REPUTATION_API_KEY` secret and, while it is
missing, the old one, so the monthly run of 2026-11-01 is unaffected; the owner adds the new
secret under Settings → Secrets and variables → Actions and deletes the old one at leisure
(done 2026-11-04 and the fallback removed, see (h) below).

**Outcome (2026-11-04).** The second decision built the same day in a worktree, test-first:
658 tests green plain and with `-I`, the lint clean on 1,840 rows, 726 names and 241 comments
rewritten by a script that checked every `VALUE` unchanged (`unifi-blocklist.txt` is the
same), the workflow's fallback removed, the README, CHANGELOG and the wiki page that showed a
`vt-` row and a credit reworded with it. Reviewed once before the merge (seven findings, none
critical): the source list lost the brands and scanners a label names as the subject and the
dash class widened, both above; the lost advisory numbers and the first outcome's stale
sentence are recorded; and the bot is restarted right after the merge, since the running one
would otherwise write a `vt-` name the next job's lint refuses.

### D13. Inbound reputation blocks and feed members do not alert live (decided and built 2026-10-31)

**Problem.** On 2026-10-31 the owner asked whether the house was under attack: the bot had
sent dozens of alerts through the night, each with a note. The capture showed about 160
inbound connections an hour, steady since midnight, blocked by the Anti-Malware blade's
IP-reputation protection, almost all from one scanner range that has been in the feed as an
`IP Range` row since 2026-10-20, plus two single hosts. Nothing had passed and no device inside
had reached anything. The alert rule as built under D6 alerts on any Threat Prevention row with
an enforcing action and a public address, once an hour per source, destination and protection;
a range with some fifty live hosts therefore produced some fifty alert-and-note pairs an hour,
held to ten in ten minutes by the cap: about 40 notes between midnight and 05:00, at roughly
$0.03 each. These rows say nothing new. The gateway blocks them by reputation, the feed already
lists the range, and the daily check mines the same sources and sends the flagged ones to
block.

**Decision.** An inbound detection (a public source, our address the destination) raises no
live alert when its source is already in the feed (a member, or an address inside an `IP
Range` row) or when its protection is a reputation verdict on the source (`Protection Type`
"IP reputation", the row's `scope` naming the source, no named protection or attack). Both are
counted in the morning brief as before. Everything else is unchanged: a LAN device reaching a
feed member, an outbound detection (the gateway's own outbound traffic is logged with the WAN
address as source, so the `scope` check keeps a verdict on its destination live), and an
inbound detection with a named protection (an IPS signature, a scanner pattern) from a source
not in the feed still alert live. The daily check is untouched: the quiet sources remain candidates
for the feed.

**Outcome.** Built 2026-10-31 in a worktree, test-first, and merged the same day; the bot
restarted on the new rule.

### D14. A lookup the reputation service does not answer costs that indicator, not the run (decided and built 2026-11-02)

**Problem.** The daily check of 2026-10-31 died at 07:30 on `socket.timeout` inside
`vt_check.make_fetch`: one of its lookups got no answer within the 30 s timeout, the exception
left `vt_check.run` through `spark_logs.py`, and the morning ended with a traceback, no rows
added, no cache written and no brief. `make_fetch` caught only `HTTPError` (an answer with an
error status); a timeout, a refused or reset connection, a name that did not resolve, a cut
or non-JSON body all propagated. The news agent had wrapped its own `fetch` to turn such
failures into `error` verdicts (D7's review); the daily check, `vt_check.py` by hand, the
monthly `--recheck` and the bot's additions had nothing, and the bot's `stopped: …` line (D6)
ended a whole batch on the first lost request.

**Decision.** `vt_check.lookup` catches the transport failures (`OSError`, which covers
`URLError` and the socket errors, `http.client.HTTPException`, and `json.JSONDecodeError` or
`UnicodeDecodeError` for a body that is not JSON; a `ValueError` raised before the request goes
out, `http.client` refusing a malformed key as a header value, is a bug and still propagates)
and returns a result of its own, `unreachable (<reason>)`, so every caller gets
the same behaviour: `lookup_retrying` tries the lookup once more after `RETRY_WAIT` (10 s), as
it already tried a 429 again after 61 s; a lookup unanswered both times is recorded as
`unreachable`, nothing is cached for it (the daily and news caches write only verdicts) and
the run goes on to the next indicator. `UNREACHABLE_STOP` (3) unanswered lookups in a row end
the run the way the quota stop does: the rest are `unchecked`, the feed holds the rows done so
far, and the program says `The reputation service did not answer; N … still need checking.`
(`vt_check.py` and the news agent) or `…; rerun tomorrow for the rest.` (`spark_logs.py`, exit
1 like the quota stop; the day's outbound lookups are then left for another day too). A 404
or an error status counts as an answer and starts the count again. `vt_check.stop_reason`
tells the callers whether a run ended early and why. The daily summary line gains `did not
answer: N` when there were any; the morning brief lists `unreachable` lookups among its
errors, grouped like the other failed lookups, and the stop line with them; the news agent
removed its own wrapper (the same failures are `unreachable` now, exit 2 as before, with the
stop reported in so many words); the bot's reply carries `<indicator>: unreachable (<reason>)`
and `N unreachable` in its counts line instead of stopping, and logs no error for it.
A lost request whose retry meets the minute's 429 still gets the 61 s wait and one more try;
a 200 whose body lacks the object is an `error` verdict rather than a `KeyError`; and the
quota stop's count of what is left includes the unanswered lookups before it. Everything else
is as it was: a refused key still raises `VTError`, a 429 is still the quota stop, and a crash
inside the bot's check still says `stopped: …`.

**Known limit.** Unanswered lookups that alternate with answered ones never make three in a
row, and each costs up to 70 s (two 30 s timeouts and the wait): a flaky hour lengthens the
daily check and its lock window instead of ending it. A cap on a run's total is left for the
tuning under open item 4, on evidence that it happens.

**Outcome.** Built 2026-11-02 in a worktree, test-first (the five test modules that touch a
lookup), reviewed once (eight findings, seven fixed, the known limit above recorded), and
merged the same day; the bot restarted on the new `vt_check`.

### D15. The news check runs weekly, on Sundays (requested and decided 2026-11-30)

**Request.** The owner asked for the news check (D7) once a week instead of every morning.

**Decision.** `launchd/com.spark-ioc-feed.news.plist` gains `Weekday` 0: the job runs on
Sundays at 06:30 and on no other day. The code is
unchanged: the agent already asks for the reporting of the last seven days (`REPORT_DAYS`) and
drops older reports, so one run a week still covers the whole week. The three-day re-lookup
window (`RECENT_DAYS`) and the cap of 40 lookups a run (`MAX_CANDIDATES`) stay as they are.

**Cost and trade-off.** The Claude call averaged $1.32 a run over its first six runs (the cost
review of 2026-11-04), about $40 a month daily; weekly is about $6. A week's reporting now gets
one run's 40 lookups where daily runs gave it up to 280, so in a busy week the candidates past
the cap (kept newest report first) are left out. Raising the cap for the one weekly run belongs
to the tuning under open item 4, on evidence in the `news usage` and `dropped` lines that the
cap is hit; up to 100 fits the day's 500 beside the daily check's 400, at the cost of that
Sunday's 60 for the bot. A run missed while the Mac is off is skipped as before, which now
leaves two weeks between runs; `launchctl start com.spark-ioc-feed.news` makes it up by hand.

**Outcome.** Built 2026-11-30 in a worktree, test-first (the plist test now asks for
`Weekday` 0); the installed LaunchAgent is replaced and reloaded after the merge.

### D16. Live alerts only for what got through; one weekly report of every attempt (requested 2026-12-08)

**Request.** The owner gets too many alerts about attacks the gateway had already blocked. They
want a Telegram message only when an attack was not blocked, with its indicator then added to
the feed. Once a week they want a report of every attempt: what was blocked, where it came from,
and whether an attacker group is behind it. Asked about the morning brief, they chose "only
when needed". Shown two mockups of the weekly report, they chose one plain chat message over a
designed page sent as a file.

**Findings** (the capture of 2026-10-28 to 2026-12-07, replayed through the live rule).
- The live rule (D6 as narrowed by D13) matched 20,613 rows over the six weeks, 184
  source-destination-protection pairs a day in all. Every one carried a blocking action. In
  the last week alone it matched 3,110 rows, again all blocked. Those alerts are the noise the
  owner means.
- Not one Threat Prevention row had the action `detect`. The rows the gateway let pass
  (`monitor`, `accept`, blank) were benign: a protocol monitor on an OS vendor's safe-browsing
  lookups, a header-spoofing accept on TV streaming CDNs, and the anti-virus blade monitoring OS
  update downloads. No LAN device reached a feed member (0 rows), and no inbound connection was
  ever accepted.
- The blocked outbound detections of the last week were all protocol anomalies, none from the
  Anti-Bot or anti-malware blades. One LAN computer's public DNS resolver sent an oversized
  answer 3,062 times. Two phones sent oversized pings and one sent a malformed packet.
- Since 2026-10-28 the daily check has found three outbound hits, meaning destinations a LAN
  device reached that the reputation service flags. One phone reached two of them, flagged by 9
  and 10 engines. The third, a large web portal flagged by 3, is very likely a false positive.
  By design these were reported and never added.
- The gateway's inbound blocks carry no attribution. The reputation blocks name no family,
  attack, campaign or country, and their confidence is 0. Team Cymru's bulk whois resolved all
  17,634 sources of the week in one query, in seconds (port 43, free, no key), giving country,
  AS number and network name. Shodan's InternetDB knew nothing of the busiest sources.
- The week of 2026-12-01 to 12-07, with the house's own WAN address left out, had 291,273
  inbound blocks from 17,634 addresses: 266,693 firewall drops, 24,543 reputation blocks and 37
  other Threat Prevention drops. TCP 31402, a port no common program uses, took 173,482 of them
  from 1,939 cloud hosts. Telnet came from 916 addresses, and the XMEye-type recorder port 34567
  from 34. By network, the top sources were Alibaba, Tencent, Korea Telecom and two research
  scanners (Modat and ONYPHE, 8% together). No source named an attacker group.

**Approaches.**

*Where the weekly report runs.*
- **Chosen: a script and job of its own.** `weekly_report.py` runs from a Sunday LaunchAgent. It
  reads the week's capture itself (about 30 s), and a failure in it leaves the daily check
  untouched.
- Rejected: a step at the end of the Sunday daily check. It means fewer jobs, but that run
  already holds the feed lock for about 100 minutes and died once (D14). A report fault would
  cost the check, or the other way round.
- Rejected: a bot command only. The owner asked for a report every week, unasked.

*What says who is behind it.*
- **Chosen: Team Cymru's bulk whois only**, plus two fixed lists in the code: known research
  scanners by AS number, and port patterns that match a botnet family's spreading behaviour. It
  is free, has no key and no quota, and covers every address. It names no group, so the report
  never names one either.
- Rejected for now: GreyNoise's community lookups for the busiest ten. They label known scanners
  and sometimes name them, but need a key and have a small daily allowance.
- Rejected: a Claude-written paragraph. It costs a few cents a week and tends to name groups
  with no evidence behind the name.

**Decision.**

(a) **Live alerts fire only for what got through** (`capture_watcher.py`).
- A Threat Prevention detection alerts only when the gateway let it pass: `ALERT_ACTIONS`
  becomes `{"detect"}`.
- A feed alert (a LAN device reaching a feed member) waits `FEED_HOLD` (60 s, our call) before it
  is decided. The capture logs the access rule's `accept` for a connection that Threat
  Prevention then blocks, so a lone `accept` row proves nothing. If a blocking row (`prevent`,
  `drop`, `reject`, `block`) for the same device and destination arrives within the hold, the
  alert is `Blocked, check this device:` (the owner's rule below; a device calling a listed host
  is the signal, whichever blade stopped it). Otherwise it is `Got through:`. A connection gets
  through in the window between a row's commit and the gateway's next fetch of the feed, which is
  up to 30 minutes. The hold costs a true alert a minute. The six weeks held no feed-member row,
  so the pairing is untested on real data; the tests replay both orders.
- A passed detection's alert starts `Got through:`.
- D13's quieting of inbound reputation verdicts and of feed members stays. With blocked rows
  gone it rarely matters, but it costs nothing. The cooldown, the alert cap and the note cap are
  unchanged.
- One kind of blocked row still alerts live, on the owner's word (2026-12-08): an outbound
  detection from a `NOTE_BLADES` blade (Anti-Bot, Anti Virus, Threat Emulation, Anti Malware)
  whose source is a LAN device. The block stopped the call, but the device calling a known-bad
  host may already be infected. Its alert starts `Blocked, check this device:` and keeps its
  note on the destination. A blocked protocol anomaly (SmartDefense, IPS) on outbound traffic
  stays quiet. There were none of these in the last week; the outbound blocks were all of that
  quiet kind.
- **Built details of the hold** (2026-12-08):
  - A feed hit is held `FEED_HOLD` (60 s) in a table keyed by device and target. A further row of
    the same pair joins the hold and does not restart it.
  - A blocking row from the same device to the same destination address also marks the held
    hit blocked, even when the two rows name the target differently (the host name in one, the
    address in the other) and even when the blocking row is no feed match itself.
  - A hold cut short by a stop goes out with the verdict so far (blocked if a blocking row was
    already seen, else `Got through`, the cautious side): the watcher's `finally` releases every
    held hit, and the bot's SIGTERM handling waits up to `WATCHER_JOIN` (10 s, inside launchd's
    20) for the watcher thread to do it.
  - Known limit: an unclean stop during a hold (SIGKILL, a power cut, a panic, or a flush that
    overruns launchd's 20 s) loses that held hit, because the watcher's saved position is already
    past it. A clean stop, including `launchctl kickstart -k`, flushes it.
- Each alert of either kind that the watcher sends is appended to `syslog/alerts.jsonl`, one JSON
  line with time, kind, device, indicator and action, for the weekly report. The file is
  private, like everything under `syslog/`.

(b) **An outbound hit flagged by 5 or more engines joins the feed** (`spark_logs.check`).
- The outbound lookups still run as a dry run, so the cache and the report stay as they are.
- A hit with at least `OUTBOUND_ADD_MIN` (5) malicious engines, for an address or a name alike,
  is then added through the same path as an inbound addition (`vt_check.feed_row`, `confirmed`
  note). It carries the label `Outbound destination - Spark syslog <day>`, takes the commit's
  `each flagged by 5+ engines` wording, and is still reported with its devices.
- A hit flagged by 3 or 4 engines is reported only, as today.
- What already keeps a destination from a lookup also keeps it from the feed: the allowed vendor
  suffixes, `syslog/allow.txt`, the never-block host and the shared platforms.
- When a family apex was looked up, the row is the apex, as looked up.
- The run log's line becomes `OUTBOUND HIT  <indicator>  (<ratio>)  reached by <devices>  added`
  or `…  reported`, and the brief's parser reads both.

(c) **The morning brief goes out only when needed** (`daily_check.sh`, `spark_brief.py`).
- A run sends a message only when something got through (an outbound hit, added or reported) or
  the system itself needs attention. These are our calls:
  - an `ERROR` line, such as a failed push;
  - a quota stop or an unreachable stop;
  - no capture file for the day before, meaning the receiver was down. This is the brief's own
    health signal, and a silent morning must not hide it.
- A single failed lookup (`error (HTTP 500)`, one `unreachable`) sends nothing. It is counted in
  the weekly report.
- Otherwise the run sends nothing and logs `Nothing got through; no brief sent.`
- Each outbound hit is appended to `syslog/alerts.jsonl` like the watcher's alerts (kind `added`
  or `reported`, with its engine count).
- None of last week's runs would have sent a message. The week before, the seven failed pushes
  (a lost push credential, 2026-11-24 to 11-30) would each have sent one.
- The failure notice for a run that dies before its brief is unchanged.
- The brief shrinks to what got through and the errors. Each hit is one line:
  - `Got through: <device> reached <indicator> (<n> engines flag it). Added to the feed; the gateway blocks it from its next fetch, within 30 minutes. Check that device.`
  - `Possibly bad: <device> reached <indicator> (<n> engines flag it). Not added. Check that device if the name is unfamiliar.`
- SENT TO BLOCK, TOP PROBING SOURCES, the blade counts and INDICATORS ENTERED leave the brief
  for the weekly report.
- The attacker notes go only with the outbound hits that were added, not with inbound sources
  sent to block.
- The delivery marker advances on a quiet morning too. It no longer feeds a section of the brief:
  the "INDICATORS ENTERED" section it served left the brief, and `committed_rows` is gone.

(d) **A weekly report** (`weekly_report.py`, `launchd/com.spark-ioc-feed.weekly.plist`).

*When it runs.* Sundays at 09:30. Since 2026-12-01 the daily check has pushed by 07:55–09:00.
The report takes no lock: it only reads four things.
- The capture.
- `syslog/alerts.jsonl`.
- The daily check's log.
- The feed's git history.

It covers the seven capture days that ended on Saturday. A run the Mac missed is made up with
`launchctl start`, like the news job.

*What it counts.* Inbound blocks only: rows whose source is public and whose destination is not
on the LAN, with blocking actions, from the firewall, reputation and other Threat Prevention
blades. It leaves out the house's own WAN address, learned per day as `spark_logs._learn_wan_ip`
learns it.

*What it sends.* One message, in the order of the chosen mockup:
1. Title and dates.
2. The verdict, from the lines in `syslog/alerts.jsonl` dated within the seven days.
   - When there are none: `Nothing got through. No device reached a listed address.`
   - Otherwise, one line per kind with its count and days: got through, added; blocked, check
     the device; possibly bad, not added.
3. Totals: attempts and distinct addresses.
4. *What they tried*: a monospace table of the biggest named services (a fixed map from port to
   plain name: telnet, SSH, RDP, ping, recorders 34567 and so on), `Bad reputation`, the busiest
   unnamed port, and `Everything else`.
5. *Where from*: the top five countries as a share, and the top three networks.
6. *Who*:
   - `Named attacker group: none found`, which is always the case with this source. It stays a
     line so a later source can fill it.
   - Research scanners as a share, from `SCANNER_ASNS` (Modat, ONYPHE, Censys, Shadowserver,
     Shodan and the like, by AS number).
   - The botnet pattern: the number of addresses on telnet 23/2323 or the recorder port 34567,
     with `the way Mirai-type botnets spread`.
   - `Rest: unattributed`.
7. *Busiest addresses*: the top four, each with its attempts and country.
8. *Feed*: rows added and removed in the week, from the feed's git history.
9. *Checks*: how many daily checks finished, our call on the definition.
   - It counts the daily checks that started in the seven days before the report, from the
     `Daily check starting` lines in `daily-check.log`.
   - A check counts as finished when it reached its brief step: a brief was sent or `Nothing got
     through` was logged.
   - An early stop (quota, unreachable) counts as finished, with the stop named.
   - A check still running at 09:30 is named as running.
   - Also listed: the week's single failed lookups, as one count.

*How it formats and fails.*
- The message goes with `parse_mode` HTML. `telegram_api.send_message` gains an optional
  `parse_mode`; every other message stays plain text. Every string the report inserts is
  `html.escape`d, and the tables are `<pre>` blocks.
- The report keeps under the 4,096-character limit through its fixed row counts.
- A whois that fails or times out leaves the country, network and scanner lines out, with
  `Country and network lookup unavailable this week`. The report is still sent.

**Anti-goals.** An alert the owner learns to ignore. A report that names a group no source
named. A quiet morning that hides a dead job (see the known limits).

**Cost.** Fewer paid calls than today. The notes go only with an added outbound hit or a
`Blocked, check this device:` alert. The six weeks had two of the first kind and none of the
second. One whois connection a week. No reputation lookups beyond today's.

**Known limits.**
- A quiet morning now looks the same as a morning the check never ran. Before, a missing brief
  was itself the warning. The weekly report counts the week's finished checks, `/status` shows
  the last one, and a run that starts and fails still sends its notice. A Mac that was off sends
  nothing until Sunday.
- The attribution names networks and patterns, not people. A group is named only when a source
  names it, and Team Cymru never does.
- An addition at 5 engines can still be a false positive for a site the household uses. The bot's
  removal path and `allow.txt` undo it, and the morning message says what was added.

**Left to the builder.**
- The exact port-name map, the scanner AS list and the row counts that keep the message under
  the limit.
- How the daily check's run log tells the brief that the run had something to say.
- The plist, copied from the news job's with `Hour` 9, `Minute` 30 and its own log.
- Tests first, in the style of the existing modules. The whois socket and Telegram are faked.
- The README, the CHANGELOG, section 2 above, D6's "every run ends with one Telegram message",
  and the wiki's How-it-works page, all updated in the same build.

### D17. The news check asks again, looks again after a day, and catches up (requested 2026-12-24)

**Request.** The news check of Sunday 2026-12-20 found nothing because the model opened no
report, and nothing said so. The owner asked for a retry, and for two more things: a second
lookup of the indicators a report names but too few engines flag, since they expect the count to
rise after 24 hours, and a later lookup for what the lookup limit left out.

**Findings** (the news log of 2026-10-30 to 2026-12-24: 33 model calls, 360 indicators looked up).
- *Empty calls.* Three calls opened no page and named nothing (2026-11-03, 2026-11-24 and
  2026-12-20), and each ended as `No candidates today`, exit 0. The other 30 all opened a page and
  named something, so the two signs together tell an unread week from a quiet one. The next call
  after each of the three was the same request and read normally (87, 30 and 62 named). One in
  eleven is about five Sundays a year.
- *Counts do rise.* 159 of the 360 were under the bar at their first lookup. 68 of those were
  looked up again 4 to 6 days later, because a report still named them, and 21 of the 68 (31%)
  had passed the bar, three of them from 0 engines. Nothing is known about 24 hours: the code never
  looks again within three days.
- *Second looks have stopped.* They happened only because the job ran daily. Since it runs weekly
  (D15) an indicator is looked up once, unless a report of the next week names it again.
- *What the limit left out.* The cap of 40 lookups dropped 119 candidates in four runs (59, 16, 22
  and 22). Daily, most came back the next morning. Weekly, they are lost, and so is what a quota
  stop or an unanswered lookup leaves.
- *There is room.* The news check's 40 lookups a day are used on Sundays only.
- *Why the model stops early* is unknown, because the log keeps none of its words. The API's
  documentation does not say whether a page that failed to load is in the `fetches` count.

**Approaches.**
- *Wake the news job every morning, and call the model only while the week is unread*
  (recommended). It has the lock, the lint, the lookups, the commit and the notices already, and
  its share of the quota is free on the other six days.
- *A step inside the 07:30 daily check.* No schedule change, but it lengthens the lock window and
  adds failure paths to the job that matters most.
- *Only the next Sunday's run.* No new schedule, but seven days late instead of one, and the old
  indicators compete with the new week's for the same 40 lookups.

**Decision proposed.**

*1. An unread week is asked again.*
- An answer is unread when the call opened no page (`fetches` is 0) and named no indicator.
  `news_agent.py` then waits `RETRY_WAIT` (30 s) and sends the same request once more. The second
  answer stands if it opened a page or named an indicator.
- If both are unread, Telegram gets one line: `News check failed: the model opened no report in
  two tries; it asks again tomorrow`. The job runs every morning, so the next one asks again, until
  the week is read. This also makes up for a rejected key, an outage and a Mac that was off on
  Sunday.
- The log gains the end of the model's own words for each unread answer, stripped of hidden
  characters, and the error code of any page that failed to load. This stays on the Mac.

*2. Under the bar: look again after 24 hours.*
- An indicator from a report that gets a verdict under the bar (3 engines for names and URLs, 5
  for addresses), or that the service does not know, goes on a waiting list,
  `syslog/news-waiting.json`, with its label.
- It is looked up again 1, 3 and 6 days after the first lookup. The first is the owner's 24 hours.
  The other two are there because the evidence is for 4 to 6 days. It is added the first time it
  passes the bar and leaves the list then, or after the third look.
- The bar does not change. A report alone still never adds a row.

*3. What the limit left out waits for the next morning.*
- Candidates over the cap, and those left unchecked by a quota stop or an unanswered lookup, go on
  the same list and are looked up on the following mornings, for up to seven days.

*The mornings.*
- Every day at 06:30, at most 40 lookups: the new reports' candidates first, then what was never
  looked up, then second looks, nearest the bar first. The heaviest week so far would need under
  200 lookups after its Sunday, and the six mornings give 240.
- A morning with nothing due takes no lock and sends nothing. Added rows are committed and pushed
  as today, `Add N indicators from news <date>`, and counted in the weekly report.
- The first run puts the last seven days' under-bar verdicts on the list. The 22 names dropped on
  2026-12-24 were not written down, so they return only if a report names them again.

**Not included.** The addresses that probe the gateway. Of 27 that had 1 to 4 engines and were
looked up again a month or more later, 4 had passed the bar, the gateway drops them all anyway, and
the daily check mines its own leftovers again the next morning.

**Cost.** Lookups are free. The bot and runs by hand share 60 lookups a day on every day again,
as before D15. The model is still called once in a normal week, $1.24 on average ($0.51 to $2.42);
an unread call costs $0.26 to $0.31 on top. The lookups end by about 06:45, before the 07:30 check.

**Known limits.**
- 24 hours may turn out too early for most. The log shows which look added a row, so a look that
  adds nothing can go.
- A call that opens one page and reads little is not caught.
- An indicator that no engine picks up within six days is dropped, as today.

**Left to the builder.** Tests first, in `tests/test_news_agent.py` and `tests/test_news_check.py`.
The file's exact form, how a run by hand asks for a new reading in a week already read, and the
exit statuses. `launchd/com.spark-ioc-feed.news.plist` loses its `Weekday`; the installed
LaunchAgent is replaced after the merge, on the owner's word. The README, the CHANGELOG, section 2
and the wiki in the same build.

**Outcome.** Approved and built 2026-12-27, tests first, in the worktree `d17-news-retry`. The build
plan with the builder's choices is `docs/superpowers/plans/2026-12-27-d17-news-retry.md`. The ones that
show:
- The model is asked when the last reading is older than the week's Sunday. `ASK=1` asks again by hand.
- When the model cannot be reached or opens nothing, the lookups that are due go on, and the run fails
  at its end with one notice.
- A page counts as opened when it came back in the reply, or when the API's own count exceeds the
  failures, because its documentation does not say whether that count includes failed pages.
- A name that a new week's report repeats starts over, unless it was looked up in the last three days.
  That is most often so, since a name first looked up on a Sunday has its last look on the Saturday.
- A name whose lookup keeps failing stays due for seven days, and each of those mornings sends the
  failure notice. No news lookup had failed by 2026-12-24.

## 5. Operating it

- Is the system up? Send `/status` to the bot first: five lines, the receiver, the last daily
  check, the next re-check, the bot's uptime and its last error. No answer means the bot or
  Telegram is down, or the bot is busy with a long check (up to about 13 minutes);
  `launchctl list | grep telegram` shows a PID next to `com.spark-ioc-feed.telegram` when the
  job is running.
- Is the receiver up? `launchctl list | grep spark` shows a PID next to `com.spark-ioc-feed.syslog`;
  `lsof -nP -iUDP:5514` shows Python on `*:5514`; today's `syslog/spark-<day>.log` grows, and
  `~/Library/Logs/spark-ioc-feed/syslog-receiver.log` says `receiving from <the gateway>`. A
  `dropping datagrams from <address>` line names a sender that is not the gateway; a `WARNING`
  that the default route could not be read means it keeps every sender until restarted.
- Did the daily job run? `~/Library/Logs/spark-ioc-feed/daily-check.log`, one timestamped line
  per step; `OUTBOUND HIT` lines are the ones to read.
- Run the daily job now: `launchctl start com.spark-ioc-feed.daily`. Until its push it holds
  the feed lock, and the bot answers an addition by saying so. A lock left by a killed bot is
  taken over after three hours; `rmdir syslog/.feed-lock` clears it at once.
- Did the news job run? `~/Library/Logs/spark-ioc-feed/news-check.log`: on Sundays its `news usage:`
  line says what the model call cost; every morning the `N to look up today` line says how many
  lookups were due and how many names wait, and `syslog/news-<day>.txt` holds the day's with their
  labels. `syslog/news-waiting.json` holds the rest and the day the week was read (`read`). Run it
  now: `launchctl start com.spark-ioc-feed.news`; ask the model again in a week already read:
  `ASK=1 bash news_check.sh`; a dry run by hand that looks up but commits
  nothing: `DRY_RUN=1 bash news_check.sh`.
- The bot's log is `~/Library/Logs/spark-ioc-feed/telegram-bot.log`: a timestamped line for
  its start, for a message ignored from another chat, and for each error. Restart the bot: `launchctl kickstart -k gui/$(id -u)/com.spark-ioc-feed.telegram`.
  Stop it: `launchctl bootout gui/$(id -u)/com.spark-ioc-feed.telegram`.
- If the Keychain items are missing the bot logs that it found no `TELEGRAM_BOT_TOKEN` or
  `TELEGRAM_CHAT_ID` (service `spark-ioc-feed`), or that `TELEGRAM_CHAT_ID is not a number`, and
  exits after 300 s, and launchd starts
  it again, so the line repeats every five minutes until they are stored. To see which
  is missing: `security find-generic-password -s spark-ioc-feed -a TELEGRAM_BOT_TOKEN` (and
  the same with `-a TELEGRAM_CHAT_ID`) prints the item or says it was not found. Store it
  (README, "Setting it up") and restart the bot as above. A note that says `(context note
  unavailable: …)` names its reason, such as a missing `ANTHROPIC_API_KEY`.
- After a reboot: unlock FileVault; nothing else to do.
- The gateway's side: Logs & Monitoring → External Log Servers → Syslog Servers must point at
  this Mac's LAN address, UDP 5514, Security logs; the address has a DHCP reservation.

## 6. Open items

1. Done 2026-10-29: `sha_pinning_required` is set in the repository's Actions settings (D8), once
   the pinned `actions/checkout` was on main; it could not be set while the workflow named a tag.
2. Done 2026-10-29: D7 (news agent) designed and built, its outcome recorded under it; D6's
   end-to-end check is recorded under its outcome.
3. Done 2026-10-29: the two duplicate-check implementations are one, `vt_check.FeedMembers`
   (see "No duplicates" under section 3); `spark_logs` keeps the names as aliases.
4. The Telegram bot's alert rule (which detections alert, which get a note) and its caps were set
   on measured data and the review's arithmetic; tune them on the first week of `note usage`
   lines and alerts. The same for the news agent's search and fetch caps and its 40-lookup
   share, on the first week of `news usage` lines and of rows added (D7).
5. The owner's hardening items listed under D8's outcome.
6. Lists for other products beyond the UniFi one (domains for DNS filters, URLs, hashes), the
   same way: rendered from the CSV by GitHub (D10). Published when the poll in Discussions
   shows a product that would use one.
7. Done 2026-10-30: the reputation service's public API terms restrict redistributing its
   results, so the feed's `COMMENT` note carries neither the service's name nor the engine
   count (`confirmed <date>` / `added unchecked <date>`), the public face names no lookup
   service, and `CONFIDENCE` stays as this feed's own band (D12). Done 2026-11-04, the rest:
   confirmed rows are `confirmed-<type>-<hash>`, no hand-added row credits its publisher, and
   the lint holds both (D12, second decision). Left open under D12's known limits: the engine
   counts in the monthly workflow's public log.
8. Done 2026-10-31: the first tuning under item 4. Inbound detections from a source already in
   the feed, or blocked by IP reputation alone, no longer alert live; the brief counts them
   (D13).
9. Done 2026-11-02: a lookup the reputation service does not answer is an `unreachable` result
   tried once more, three in a row end the run like a quota stop, and no program crashes on it
   (D14). The 2026-10-31 daily check had died on a socket timeout.
10. Done 2026-11-30: the news check runs once a week, on Sundays at 06:30, for about a sixth
    of the daily cost; its 40-lookup cap per run is part of item 4's tuning (D15).
11. Designed and approved by the owner 2026-12-08, built in the worktree `d16-alerts-weekly`:
    live alerts only for what got through, outbound hits at 5+ engines added to the feed, the
    morning brief only when needed, and a weekly report of every inbound attempt on Sundays (D16).
    The build plan is `docs/superpowers/plans/2026-12-08-d16-alerts-weekly.md`; merging, installing
    the weekly LaunchAgent and the wiki change follow the owner's word.
12. Designed 2026-12-24, approved by the owner and built 2026-12-27 in the worktree
    `d17-news-retry`: the news job wakes every morning, asks the model again when it opened no
    report, looks up again after 1, 3 and 6 days what too few engines flagged, and catches up on what
    the lookup limit left out (D17). Merging, reloading the news LaunchAgent and the wiki change
    follow the owner's word.
