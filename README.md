# home-threat-feed

Custom Indicators of Compromise (IoC) feed for a Check Point Quantum Spark gateway
(locally managed, Threat Prevention → IoC Feeds). Its addresses are also published as a
plain IPv4 list for UniFi gateways.

## Feed URL

```
https://raw.githubusercontent.com/yanivil/home-threat-feed/main/spark-ioc-feed.csv
```

For a UniFi gateway, the same addresses as a bare IPv4 list (see "UniFi gateways" below):

```
https://raw.githubusercontent.com/yanivil/home-threat-feed/main/unifi-blocklist.txt
```

## Gateway setup (Quantum Spark 1595, R82.00.11, locally managed)

Threat Prevention → IoC Feeds → New: Resource = the feed URL above, Action = Prevent.

- **The "Test" button fails ("URL test failed") even though the feed loads.** The WebUI test
  uses the gateway's own curl, whose CA bundle trusts neither GitHub's nor jsDelivr's
  certificate chain; the feeder daemon validates through Check Point's store and fetches the
  file fine. Proof is in `/opt/fw1/log/ioc_feeder.elg` (`github-custom: success`), reachable
  over SSH (`ssh admin@<LAN IP>`, then `expert`). A feed that is active cannot be deleted;
  deactivate it first.
- **What each indicator type enforces without SSL inspection:** IPs and IP ranges block in
  both directions (Anti-Bot logs them as "Prevent" on the WAN). Domains and URLs block the
  HTTP Host header and **DNS lookups that cross the gateway**; the TLS SNI is not used for
  blocking. Hashes are enforced by Anti-Virus on HTTP downloads.
- **For domains to work over HTTPS, client DNS must pass through the gateway**, not end at
  the gateway's own resolver: Device → Network → each LAN → DHCPv4 Settings → DNS → "Use the
  following IP addresses" with an external resolver (e.g. 9.9.9.9 / 149.112.112.112). Then
  the Anti-Bot DNS trap answers feed domains with `62.0.58.94` and nothing connects.
- **Close the bypasses** with outgoing firewall rules above the cleanup rule: block service
  QUIC (UDP 443, otherwise HTTP/3 skips inspection); block DoH and DoT (the `DoH` application,
  a custom TCP 853 service, and URL entries for `dns.google`, `cloudflare-dns.com`,
  `one.one.one.one`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`,
  `dns.nextdns.io`, `dns.adguard.com`); block NetBIOS and SMB to the Internet (the `NetBios`
  service group, `microsoft-ds-udp`, and a custom TCP 445 service), which Windows otherwise
  leaks outward.
- **IoT policy vs. external DNS:** the Spark's IoT protection in *Prevent* mode only allows what
  Check Point's per-device profile lists. After the DNS change, the Roomba's lookups to 9.9.9.9 and
  its AWS IoT session (`*.iot.us-east-1.amazonaws.com`) fell outside its profile and were dropped
  silently for 36 hours. Keep IoT assets on *Monitor* (or add their real endpoints), and reboot a
  device that has gone quiet; its boot shows in syslog as an NTP burst.
- **Verify from a LAN device:** `dig +short <a domain from the feed>` must return `62.0.58.94`.

## UniFi gateways

`unifi-blocklist.txt` is the feed's `IP` and `IP Range` rows as a bare IPv4 list: one address
or CIDR network per line and nothing else, ranges as CIDR, an address inside a range left out.
It is rendered from the CSV by `unifi_list.py` and kept in step by GitHub Actions
(`.github/workflows/unifi-list.yml` after every push that changes the feed, and a step of the
monthly re-check), so the jobs on the Mac never touch it; it lags the CSV by about a minute.
Domains, URLs and hashes are not in it: a UniFi firewall matches a domain list by the
addresses the names resolve to, which hits shared hosting, and cannot use URLs or hashes.

On UniFi Network 11.0.83 or later (UniFi OS 6.0.10 or later):

1. **Networks → Network Lists → Create New**: Type **IP**, Source **Dynamic**, the list URL
   under "Feed URL", refresh every **24 hours** (the feed changes a few times a day; the
   gateway alerts when a refresh fails).
2. **Firewall policies** (zone-based), action **Block**, placed above any allow rule for the
   same traffic: External → Internal with the list as source, External → Gateway with the
   list as source, Internal → External with the list as destination.
3. After the first refresh, Network Lists shows the list's entry count.

A UniFi list holds IPv4 or IPv6, not both; this one is IPv4 (the feed has no IPv6 row today).
The menu names come from vendor guides for Network 11, not from Ubiquiti's own documentation,
so expect small differences between versions. By hand, `python3 unifi_list.py` renders the
list from the local CSV.

## Format

Check Point indicator CSV. Header line must stay exactly as is:

```
# UNIQ-NAME,VALUE,TYPE,CONFIDENCE,SEVERITY,PRODUCT,COMMENT
```

| Column     | Values |
|------------|--------|
| UNIQ-NAME  | any unique text |
| VALUE      | the indicator |
| TYPE       | IP, IP Range (`a.b.c.d-a.b.c.e`), Domain, URL, MD5, SHA1, SHA256 |
| CONFIDENCE | low / medium / high / critical (optional to the gateway, default high; required here) |
| SEVERITY   | low / medium / high / critical (optional to the gateway, default high; required here) |
| PRODUCT    | AB for IP / IP Range / Domain / URL, AV for hashes (optional to the gateway, default AV, which is wrong for an address or a name; required here) |
| COMMENT    | free text (optional) |

The gateway re-fetches the file every 30 minutes (configurable under IoC Feeds → Settings).

`feed_lint.py` holds the file to this format and refuses the rest: the header exactly as above,
seven fields in every row with all but the COMMENT filled in (the gateway's defaults never apply
by accident), a VALUE of its TYPE and normalised (lower-case domains and hashes, public
addresses, ranges as `a.b.c.d-a.b.c.e`), no VALUE or UNIQ-NAME twice, no hidden character, and
none of the hosts this system itself needs (github.com, raw.githubusercontent.com,
api.telegram.org, api.anthropic.com, www.virustotal.com) nor a Domain that covers one of them,
no COMMENT that names the lookup service or credits a research outlet or agency (the feed says
`confirmed <date>` and `External report <date>`, not where), and no UNIQ-NAME that names the
service (a confirmed row is `confirmed-<type>-<hash of the value>`).
Every writer runs it before committing: the daily check (after its pull and again before its
commit), the Telegram bot and the monthly re-check; a hand edit is committed the same way
(`python3 feed_lint.py && git commit …`, as in the recipes below). By hand, `python3 feed_lint.py`
lists the problems as `line N: …`, each naming the field to fix.

## Adding an indicator

Edit `spark-ioc-feed.csv` in the GitHub web editor, add one line per indicator, commit.
No spaces around commas. Do not put commas inside the COMMENT field. A web edit reaches main
unchecked: when it broke the file, the next daily run stops at its lint with the problem in its
log and in the morning message, and adds nothing until the file is fixed.

## Adding indicators checked against a reputation service

`vt_check.py` looks up each indicator in a reputation service and appends the ones that enough
engines flag as malicious to `spark-ioc-feed.csv`. It needs Python 3 only (no packages)
and an API key for that service, read from the `VT_API_KEY` environment variable or, when that
is not set, from the login Keychain item described under "Daily check on this Mac" below.
Never commit the key — this repository is public.

```
export VT_API_KEY=your-key
python3 vt_check.py evil.com 203.0.113.7 https://bad.example/x 275a021b...fd0f
python3 vt_check.py -f iocs.txt --dry-run      # preview, change nothing
python3 vt_check.py -f iocs.txt
python3 feed_lint.py && git commit -am "Add confirmed indicators" && git push
```

In an indicators file, each line holds one indicator, optionally followed by whitespace and
a label (group, source) that goes into COMMENT; tab-separated label fields are joined with
` - `. Blank lines and `#` lines are skipped, and defanged input (`evil[.]com`, `hxxps://`)
is accepted.

- **Added** when enough engines flag it: 3 for domains, URLs and hashes, 5 for
  IPs (hosting addresses pick up a few blocklist hits just for being on a busy provider).
  `--min-malicious N` applies N to every type instead.
- **CONFIDENCE** follows the detection count: 10+ high, 5–9 medium, below 5 low. Whether
  low/medium-confidence indicators are blocked or only logged depends on the gateway's
  Threat Prevention policy. SEVERITY is always high.
- **Skipped without a lookup**: values already in the feed, duplicates, IP ranges, private
  IPs, URLs containing commas.
- **Rate limit**: the free API allows 4 lookups/min and 500/day, so the script waits 15 s
  between lookups (`--delay`). If the daily quota runs out it stops, keeps what it already
  added, and lists the indicators still to check.
- **No answer**: a lookup the service does not answer (a timeout, a refused connection, a cut
  reply) is tried once more after 10 s, then reported as `unreachable (<reason>)` and skipped;
  it is not cached, so the next run tries it again. Three unanswered lookups in a row stop the
  run like the quota does (`The reputation service did not answer; N indicators still need
  checking.`, exit 1), with the rows added so far kept.

## Adding indicators from a source you trust (no lookup)

`--trusted` appends indicators without looking them up, for feeds whose publisher you vouch
for. Rows get CONFIDENCE high and a COMMENT ending in `added unchecked <date>`.
They are not exempt from "Keeping the feed fresh" below: 90 days after that date `--recheck`
looks them up once, keeps the ones the reputation service flags as ordinary checked rows, and
removes the rest (hashes are never re-checked). An indicator the source still vouches for
after that is yours to add again.

```
python3 vt_check.py --trusted -f iocs.tsv
```

For **Cyberint IOC exports** (`Cyberint_<Group>_IOCs_<date>.xlsx`), `cyberint_xlsx.py` turns the
spreadsheets into that list, labelling each row with the group and `External export <date>` (the
feed names no vendor in its COMMENT column: the rows are republished, the export is not), and drops what a
blocking feed must not contain: shared platforms (an apex like `somee.com`, relays like
`smp10.simplex.im`; an attacker's own sub-host such as `x.netlify.app` is kept), CDN front-end
addresses (Cloudflare, Google, Akamai, Fastly, CloudFront), Tor addresses, placeholders like
`{REDACTED}`, CIDRs and anything else the format can't hold. It needs no spreadsheet package.

```
python3 cyberint_xlsx.py ~/Downloads/Cyberint_*_IOCs_2026-10-22.xlsx > iocs.tsv   # dropped values go to stderr
python3 vt_check.py --trusted -f iocs.tsv
```

Even with a trusted source, read the domain list once before adding: vendor exports sometimes
include a victim's or a legitimate company's domain, which a lookup would have caught.

## Mining the gateway's own logs

The Spark cannot export its security logs, but it can send them as syslog. Two scripts turn
that stream into checked indicators:

1. **`syslog_receiver.py`** listens on UDP 5514 and writes one entry per line to
   `syslog/spark-YYYY-MM-DD.log` (git-ignored), re-joining the entries the gateway splits over
   several datagrams. It keeps only the gateway's datagrams: those from the address given with
   `--source ADDR` (repeatable; `--source any` keeps every one), by default from the Mac's
   default-route gateway, which on this network is the Spark, read with `route -n get default`
   when the receiver starts. Its log (`~/Library/Logs/spark-ioc-feed/syslog-receiver.log`) says
   `accepting datagrams from <address> only (the default route's gateway)`, then
   `receiving from <address>` once the first one arrives. A datagram from any other address is
   dropped: the first from each such address is logged (`dropping datagrams from <address>: not
   an allowed source`, the address only), and the running total at most once an hour. If the
   default route cannot be read, the log says so in a `WARNING` and every datagram is kept, so
   the capture never stops silently. A line break inside a datagram becomes a space: one
   datagram never makes two capture lines. On the Spark: Logs & Monitoring → External Log
   Servers → Syslog Servers → Configure: UDP, the Mac's LAN address, port 5514, Security logs.
   The Spark forwards its system logs over the same stream too (`rsyslogd: …`, `root: …`,
   `lua: [AUDIT] …`); they stay in the capture, and every reader below sets them apart (the
   alerts and the weekly report ignore them) and never takes them for traffic. Give that Mac a
   DHCP reservation (Users and Objects → Network Objects → Single IP → "Reserve IP address in
   DHCP service for MAC"). `launchd/com.spark-ioc-feed.syslog.plist` keeps the receiver
   running across reboots; the install steps are in its comment. The capture grows by a few
   hundred MB a day, so `syslog_retention.py`, run by the daily check before anything else,
   gzips a day's file once it is a week old and removes it after 180 days; `spark_logs.py`
   reads the compressed days like the plain ones.
2. **`spark_logs.py`** reads the capture and sorts what it finds into two kinds:
   - **outbound**: names (or addresses) that LAN devices connected to. A hit flagged by 5 or
     more engines (`OUTBOUND_ADD_MIN`) is **added** to the feed, labelled
     `Outbound destination - Spark syslog`; one flagged by fewer is only **reported**. Either
     way the run lists the devices that reached it, because an outbound hit means a device
     needs looking at. Whatever keeps a destination from a lookup (the vendor suffixes,
     `syslog/allow.txt`, shared platforms) keeps it from the feed too.
   - **inbound**: public addresses that probed the WAN. With `--check`, those the reputation
     service flags (5+ engines) are added to the feed, labelled `Inbound probe of WAN - Spark syslog`.

```
python3 spark_logs.py                       # list what a run would check, from today's capture
python3 spark_logs.py --days 3              # ... from the last three days
python3 spark_logs.py --check               # look them up (VT_API_KEY in the environment)
python3 spark_logs.py --check --max-lookups 100
```

Lookups are the scarce resource (the free key allows 500 a day), so a run spends them in
this order, each group busiest first:

- **Inbound sources first**, but only those that probed at least `--min-inbound-hits` times
  (5: persistent probing, not one-off background noise), at most `--max-inbound` (20) a run.
  These are the rows the feed gains; adding every scanner that knocked once would grow it by
  a hundred rows a day of no value.
- **Then outbound addresses** that carried no name and were reached at least `--min-ip-hits`
  times (3), at most `--max-ips` (40) a run. A command-and-control server reached by address
  recurs; a CDN edge is seen once and never again.
- **Then outbound names**, the hunting signal: every host name a LAN device reached, except
  hosts under the well-known vendor domains listed in `ALLOWED_SUFFIXES` at the top of the
  script (`apple.com`, `googleapis.com`, `office.com`, `akamaiedge.net`, `whatsapp.net`, ...),
  matched by suffix. `syslog/allow.txt` (one suffix per line, `#` comments, git-ignored like
  the rest of that folder) extends the list for the vendors your own devices talk to. Three
  or more hosts under one apex (`rr2---sn-….googlevideo.com` and its siblings; the apex is
  the last two labels, or three under `co.uk`, `com.au` and the like) are one lookup, the
  apex: a CDN's tail of hostnames is one service. Fewer stay separate lookups, so one
  device's one host under a dynamic-DNS or hosting domain keeps its own verdict, whatever
  the apex's; hosts under a shared platform (`x.netlify.app` and its like: `SHARED_PLATFORMS`
  in `vt_check.py`, the list the import uses too) never form a family at all, since each
  tenant's page is its own indicator. A hit on a family is reported with the hosts it stands for.

The first two caps give those groups a share of the run that the names cannot take; a share
a group does not use passes down to the names. Indicators already in the feed, or looked up
within `--recheck-days` (30; `syslog/checked.json` remembers them, a family under its apex),
are skipped, and `--max-lookups` (default 400, under two hours at 15 s each) caps a run;
what does not fit is left for another day. Without `--check` the script lists the three
groups in that order, with counts (a family as its apex, with how many hosts it stands for),
so you can see what a run will do before it spends anything. The daily check below runs it
for you and pushes what it adds.

### Daily check on this Mac

`daily_check.sh` does the whole round once: `git pull`, then `spark_logs.py --days 2 --check`
with the script's own defaults, then a commit of `spark-ioc-feed.csv` (and nothing else) and a
push when rows were added. It holds the feed lock that it shares with the Telegram bot from
before the pull until right after the push, and ends by sending the morning brief when there
is something to say; see "Telegram" below. `launchd/com.spark-ioc-feed.daily.plist` runs it every morning at 07:30 local
time.

1. Store the key once in the login Keychain. Both scripts fall back to it when `VT_API_KEY`
   is not set, and the LaunchAgent has no other way to get it:
   ```
   security add-generic-password -s spark-ioc-feed -a VT_API_KEY -w 'your-key' -U
   ```
2. Install the agent (edit the two paths in the plist first if the repository lives elsewhere):
   ```
   cp launchd/com.spark-ioc-feed.daily.plist ~/Library/LaunchAgents/
   launchctl load ~/Library/LaunchAgents/com.spark-ioc-feed.daily.plist
   launchctl start com.spark-ioc-feed.daily      # run it now instead of waiting for 07:30
   ```

3. If the repository lives on an external disk, grant Full Disk Access once to the Command
   Line Tools' `Python.app` (System Settings → Privacy & Security → Full Disk Access → `+`,
   then ⌘⇧G and the path in the plist's `ProgramArguments`). All five plists (the receiver, the
   daily check, the news check, the Telegram bot, the weekly report) run their job through that binary because macOS denies
   `/usr/bin/python3` and `/bin/bash` on external volumes
   without prompting; `docs/system-design.md`, decision D1, has the details.

- Everything a run prints goes to `~/Library/Logs/spark-ioc-feed/daily-check.log`, with a timestamped line for
  each step. **Outbound hits are logged there**, as
  `OUTBOUND HIT <destination> (<ratio>) reached by <devices> added` (5+ engines: the row joined
  the feed) or `... reported` (fewer: not added), and raise a macOS notification titled "Spark
  IoC feed" (allow notifications from Script Editor if macOS asks the first time). Each one is
  also appended to `syslog/alerts.jsonl` and goes into the morning brief.
- Two days of capture are read because at 07:30 today's file holds only a few hours;
  `syslog/checked.json` keeps yesterday's indicators from being looked up twice. The default
  400 lookups take under two hours, fine for a morning job, and leave 100 of the free key's
  500 a day: 40 for the morning news check ("News agent" below) and 60 for the bot and runs by hand.
- The pull first brings in rows committed elsewhere (the GitHub web editor, the monthly
  re-check on Actions). A pull or push that fails is logged as `ERROR` with a notification,
  the run exits non-zero, and a commit that could not be pushed stays local until the next run
  pushes it. A run missed while the Mac slept happens on wake; one missed while it was off is
  skipped.
- The feed is linted (`feed_lint.py`, "Format" above) right after the pull and again before the
  commit. A feed that fails stops the run before the check, with `Daily check failed: the feed on
  main fails its lint, nothing was checked: line N: …; fix spark-ioc-feed.csv` as the morning
  message (`on this Mac (uncommitted changes)` instead of `on main` when the bad row is a hand
  edit here that the bot refused to commit); rows the check wrote that fail stay uncommitted and
  the brief's ERRORS line names the problem. Fix `spark-ioc-feed.csv` and the next run goes on.
- A run sends a Telegram message only when something got through or the system needs attention
  ("The morning brief" below); otherwise it logs `Nothing got through; no brief sent.` and
  sends nothing. A run that fails after the check (the commit or the push) sends the brief with
  the failure among its errors; one that fails before it (the lock, `syslog/`, the pull) sends
  one line, `Daily check failed: <reason>`; and when the brief itself cannot be sent, that line
  follows it as `Daily check failed: the morning brief was not sent (spark_brief.py exited N)`.
  Without a bot token or chat id these are printed in the log.
- By hand with other settings: `DAYS=3 MAX_LOOKUPS=50 bash daily_check.sh`.

## Telegram: alerts, the morning brief and sending indicators

`telegram_bot.py` is the part of the system you talk to from your phone. Its watcher
(`capture_watcher.py`, a thread of the bot) follows today's capture and messages you within a
minute or two when something got through the gateway (a LAN device reaching something in the
feed, or a Threat Prevention detection the gateway let pass) or when a LAN device called a
known-bad host and the gateway blocked the call; the daily check sends you a brief of the
previous day through the same bot, but only when something got through or the system needs
attention; once a week it sends a report of every inbound attempt the gateway blocked; and
indicators you send it are checked against a reputation service, and the flagged ones
added to the feed, committed and pushed. Only your own private chat with the bot is served: a message from
any other chat, a group you are in included, is ignored (and logged, once a day per chat). The
bot runs on this Mac as the LaunchAgent `com.spark-ioc-feed.telegram` and logs to
`~/Library/Logs/spark-ioc-feed/telegram-bot.log`. `docs/system-design.md`, decision D6, has the
design.

### Setting it up

The bot's token and your chat id live in the login Keychain under the service `spark-ioc-feed`,
like the reputation service's key; nothing about the bot is stored in the repository. This is your
checklist, once:

1. Create the bot. In Telegram open BotFather, send `/newbot` and answer its questions; it
   replies with the bot's token. Store it:
   ```
   security add-generic-password -s spark-ioc-feed -a TELEGRAM_BOT_TOKEN -w '<token>' -U
   ```
2. Pair your chat. Open the bot in Telegram from your own account (a private chat with it, not
   a group) and send it `/start`, then run
   ```
   python3 telegram_bot.py --pair
   ```
   It waits up to 50 seconds, then lists every chat that wrote to the bot with its type and
   sender, `private chat <id> from @<username> (<first name>)` (an account without a username
   shows as `from first name "<first name>" (no username)`), refuses a group (`group chat
   from …: refused — send /start to the bot from your own account, not from a group`, without
   its id), and prints the private chat's id with the command that stores it:
   ```
   security add-generic-password -s spark-ioc-feed -a TELEGRAM_CHAT_ID -w '<chat id>' -U
   ```
   Check that the sender is you, then run that command. (Bots can be found by name: if someone
   else wrote to it first, both private chats are listed and you store your own.) Without the
   chat id the bot does not start: it logs what is missing, waits five minutes and exits, as in
   step 3. A stored chat id that is not a number (the two items swapped, say) is treated the
   same way and logged as `TELEGRAM_CHAT_ID is not a number`, never with the value.
3. Install the agent (edit the paths in the plist first if the repository or your home
   directory lives elsewhere). It runs through the same `Python.app` as the other agents,
   so the Full Disk Access grant described above covers it:
   ```
   cp launchd/com.spark-ioc-feed.telegram.plist ~/Library/LaunchAgents/
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.spark-ioc-feed.telegram.plist
   ```
   If the token or the chat id is missing, the agent logs that and exits after five minutes,
   and launchd starts it again; store them and it picks them up on a later start.
4. Optional: a GreyNoise community API key adds GreyNoise's view (a known mass scanner or not)
   to the attacker notes. Without it that line says `skipped (no key)`.
   ```
   security add-generic-password -s spark-ioc-feed -a GREYNOISE_API_KEY -w '<key>' -U
   ```
5. The notes also need an Anthropic API key in the Keychain item `ANTHROPIC_API_KEY` (already
   stored on this Mac; on another one, store it the same way):
   ```
   security add-generic-password -s spark-ioc-feed -a ANTHROPIC_API_KEY -w '<key>' -U
   ```
   Without it a note is the facts followed by
   `(context note unavailable: no ANTHROPIC_API_KEY in the Keychain)`.

Then check it end to end, and tick each line:

- [ ] `launchctl list | grep telegram` shows a process id next to `com.spark-ioc-feed.telegram`.
- [ ] The receiver's log shows `receiving from <the Spark's address>`, and today's capture keeps
  growing.
- [ ] `/status` and `/help` both answer in Telegram.
- [ ] Send one test indicator that the reputation service flags (a domain that 3 engines flag, or
  an IP that 5 do) with a label, for example `<indicator> bot test`. The bot replies that it is checking,
  then `<indicator>: added (...)` and `Committed and pushed.`; `git log -1` shows
  `Add 1 indicator sent from Telegram: bot test`, and the commit is on GitHub.
- [ ] Append a crafted line to today's capture for a LAN device reaching that indicator (this
  one is for a domain; for an IP put it in `dst` instead of using `destination_domain_name`).
  A feed hit is held for a minute; then an alert arrives (`Blocked, check this device:`, since the
  line is a `drop`), and after it the attacker note:
  ```
  printf '%s Action="drop" inzone="Internal" outzone="External" service_id="HTTPS" src="192.168.1.50" dst="104.18.32.47" proto="6" destination_domain_name="<the test domain>" ProductName="VPN-1 & FireWall-1"\n' "$(date +%Y-%m-%dT%H:%M:%S)" >> syslog/spark-$(date +%F).log
  ```
- [ ] `/sources` sends yesterday's probing sources as a text file (or says there are none).
- [ ] `launchctl start com.spark-ioc-feed.daily`; the run takes up to about two hours with the
  default 400 lookups (`MAX_LOOKUPS=20 bash daily_check.sh` is a shorter run by hand). A brief
  arrives only if something got through or the system needs attention; otherwise the log ends
  with `Nothing got through; no brief sent.` Do the steps above first: until its push the daily
  check holds the feed lock and the bot will not add indicators.
- [ ] Kill the bot's process id (`kill <pid>`, the number `launchctl list | grep telegram`
  shows); a few seconds later the same command shows a new one, because launchd restarts the
  job.

To stop the bot: `launchctl bootout gui/$(id -u)/com.spark-ioc-feed.telegram`.

### Talking to it

Send the bot a message and it answers in the same chat. `/help` lists what it understands:

- **Indicators, with no command.** A message of indicators (IPs, domains, URLs, hashes;
  defanged input such as `evil[.]com` and `hxxps://` is fine), then an optional label:
  ```
  evil[.]com hxxps://bad[.]example/x MuddyWater campaign
  ```
  Every leading word that is an indicator is checked against the reputation service and added
  when enough engines flag it (the thresholds under "Adding indicators checked against a
  reputation service"); indicators may be separated by spaces or commas
  (`a.example,b.example`). The first word that is not one starts the label, which loses quotes
  and invisible characters (control, bidi and zero-width marks), has its commas made spaces and
  is cut to 120 characters. The bot first says `Checking 2 indicators, about 1 minute.` as a
  message of its own; the reply then has one line per indicator, a count, and what happened to
  the commit:
  ```
  evil.com: added (Domain 11/94 malicious)
  https://bad.example/x: clean (URL 0/94 malicious)
  1 added, 1 clean, 0 unknown to the service, 0 already in the feed
  Committed and pushed.
  ```
  An indicator can also come back `in-feed`, `duplicate`, `not-found (the service has no
  record)`, `invalid (...)`, `error (...)`, `unreachable (...)` (the service did not answer,
  tried twice; send it again later), `quota (...)` or `unchecked`. With nothing added
  the last line is `Nothing added, nothing committed.`; when the file fails `feed_lint.py` (a
  hand edit of it on the Mac, never the bot's own rows) it is `The feed failed its lint, nothing
  committed (fix spark-ioc-feed.csv on the Mac): line N: …` and the rows wait, uncommitted, for
  the fix.
- **`/trust <indicators> [label]`** adds them without a reputation check, as
  `vt_check.py --trusted` does: the rows carry `added unchecked <date>` and join
  the 90-day first check under "Keeping the feed fresh". There is no wait, so the reply comes
  in seconds.
- Both refuse what the gateway must never block, with `refused: <value> is on the never-block
  list`: a domain, or a URL's host, under the vendor domains the daily check never looks up
  (`ALLOWED_SUFFIXES` and `syslog/allow.txt`), and `github.com`, `raw.githubusercontent.com`
  (where the gateway pulls this feed from), `api.telegram.org`, `api.anthropic.com` and
  `www.virustotal.com`, or a domain that covers one of those (`telegram.org`): the same rule as
  the lint's, so a value taken here is never one the lint then refuses to commit; a label that
  names the lookup service or credits a research outlet or agency is refused for the same reason
  (`refused: the label credits a source (CISA); the feed names none, send the indicators with
  another label`). There is no override and no `/remove`: for such a value, or to take a
  row out, edit the CSV on the Mac.
- **`/who <indicator>`** says who is behind an indicator and what it did here: the facts and the
  note described under "Alerts" below.
- **`/sources [YYYY-MM-DD]`** sends that day's probing sources as a text file, busiest first,
  each with its count and `(in feed)` when the feed has it. The default is yesterday.
- **`/status`** answers in five lines:
  ```
  receiver: writing
  last daily check: 2026-10-28 07:30 done, 45 lookups
  next re-check 2026-12-18
  bot: up since 2026-10-28 09:12
  last error: none
  ```
  The receiver line says `no capture for N minutes` once today's capture has not been written
  for two minutes, and `no capture today` before the first line arrives. The last daily check is
  `running`, `done, N lookups` or `failed: <the error>`, read from the last 64 KB of the daily
  check's log. The last error is the latest one the bot logged, with its time.
- **`/help`** prints the list. So does any command the bot does not know; a message with no
  indicator in it gets the list after `No indicator in that message.`

What to expect of an addition:

- At most 50 indicators are taken from one message; the rest are reported as `N not checked,
  send them again`.
- Lookups on the free key are 15 seconds apart, so a full message of 50 takes about 13 minutes.
  The bot says how long before it starts, answers nothing else until it is done (messages sent
  meanwhile wait their turn; alerts keep coming, the watcher has a thread of its own), and holds
  the feed lock the whole time.
- The label becomes `<label> - sent from Telegram` in the row's COMMENT, ahead of the
  `confirmed <date>` note (`sent from Telegram` alone without a label). The commit holds
  `spark-ioc-feed.csv` only and reads `Add N indicator(s) sent from Telegram: <label>`.
- The bot pulls before it writes. If the pull fails nothing is added and the reply says so.
- If the daily check holds the feed lock (from before its pull until right after its push), the
  bot waits 60 seconds for it, then replies
  `The daily check has been writing the feed for N minute(s); send the indicators again later.`
  and adds nothing. The daily check, for its part, waits up to twenty minutes for the bot.
- If a check is interrupted (a refused key) the reply says `stopped: <why>`; the rows added so
  far are kept and committed. A lookup the service does not answer costs that indicator only
  (`unreachable`), and three in a row leave the rest `unchecked`.
- The bot commits whatever the feed holds that git has not committed, and the count in the
  commit message is the rows git says were added. Rows a check killed before its commit left
  behind (a restart, say) therefore go out with the next addition, under the bot's message,
  never under the daily check's.
- If the push fails the reply says `Committed, but the push failed (...); the daily check will
  push it.` The commit stays local and the next daily check pushes it.

### Alerts

An alert means something got through, or a device of yours called a known-bad host. Each is one
message, and it starts with its verdict:

- **`Got through:`** a LAN device reached something in the feed, by its name or by its address,
  and nothing stopped it; or Threat Prevention detected something on traffic with a public
  address and let it pass (Action `detect`):
  ```
  Got through: 13:05:17 — 192.168.1.50 reached c2.example.net (MuddyWater - confirmed 2026-10-01) — accept; 1× today
  ```
  That is the time, the device, the feed member with its row's COMMENT, what the gateway did
  with the connection, and how many times that device has reached that indicator today.
- **`Blocked, check this device:`** a LAN device called a known-bad host and the gateway
  stopped the call, so the block worked but the device may be infected. Either a feed member
  (`Blocked, check this device: 13:05:17 — 192.168.1.50 tried to reach c2.example.net (...) — drop; 1× today`), or a Threat Prevention block
  (`prevent`, `drop`, `reject` or `block`) by the Anti-Bot, Anti-Virus, Anti-Malware or Threat
  Emulation blade of a connection from a LAN address to a public one:
  ```
  Blocked, check this device: 10:02:11 — Threat Prevention: Anti-Bot Trojan.Win32.Agent.C2 from 192.168.1.50 to 203.0.113.70 — prevent
  ```

Everything else the gateway blocked is not an alert: blocked probes of the WAN, and a protocol
anomaly (IPS, SmartDefense) on outbound traffic. The morning brief leaves them out too; the
weekly report counts the inbound ones. A Threat Prevention row with a blank Action, `monitor`, `accept` or `inspect`, and rows
between two LAN addresses, raise nothing. Neither does an inbound row whose source is already in
the feed, or that the gateway blocked by an IP-reputation verdict on the source alone (no named
protection): known scanners, hundreds a day, nothing new to say. Text from the capture (the
protection, the action, the services, a source or destination that is not an address) reaches an
alert or a note on one line of at most 100 characters, without control, bidi or zero-width
characters. The Spark's system log lines never alert.

**The one-minute hold.** The capture logs the access rule's `accept` for a connection that
Threat Prevention then blocks, so a lone `accept` proves nothing. A feed hit is therefore held
for 60 seconds (`FEED_HOLD`) before it is sent. If a blocking row from the same device to the same
destination address arrives within the minute, even one that names the target differently (a host
name in one row, its address in the other), the alert says `Blocked, check this device`;
otherwise `Got through`. An alert is thus a minute late by design. When the bot stops during a
hold (a restart, a reboot) the held hits go out at once with the verdict so far (`Blocked, check this
device` if a block row was already seen, otherwise `Got through`, the cautious side).

Every alert is also appended, as it goes out, to `syslog/alerts.jsonl` (private, like all of `syslog/`): one
JSON line with its time, kind (`through` or `blocked`), device, indicator and action, for the weekly
report. The daily check appends its outbound hits to the same file (kind `added` or `reported`,
with the engine count).

The same pair alerts at most once an hour (a detection's pair is its source, destination and
protection). At most ten alerts go out in any ten minutes. The first one over that is replaced
by `Alert cap reached: further alerts in the next 10 minutes are counted, not sent`, and when
those ten minutes are over one message says `N alerts suppressed between HH:MM and HH:MM:` and
lists what they were, one `<device> → <indicator>, <action>` a line, ten at most, then `… and M
more`.

The watcher saves its place in today's capture after each pass (`syslog/watcher-offset.json`).
After a restart on the same day it counts the lines up to that place without alerting and alerts
the ones written while it was down, each starting with `late: `, without a note, under the same
cap: a same-day restart repeats no alert and silences none. After a restart on another day, or
with no saved place for today's file, what the capture already holds is counted without alerts.

The attacker note is a second message. It follows a feed alert (on the indicator), an inbound
detection (on its source) and an outbound Anti-Bot, Anti-Virus, Anti-Malware or Threat
Emulation detection (on its destination: the host name the row names, else the address); an
outbound IPS or SmartDefense detection gets none, and neither does a late alert. It starts with
the facts: what the capture holds about the indicator, then one line per public service
(the reputation service; for an IP also RDAP, Shodan InternetDB and, with a key, GreyNoise; for
a domain also RDAP). Then comes a note from Claude Opus 5.5, which may search the web, on who the
attacker is, what it did here, whether it is aimed at this network or scanning everything, and
what to do: at most eight lines and 1,200 characters, ending in `(note cut short)` when the
model ran out of room. A service that cannot be asked shows as `unavailable`; if the model
cannot be asked, the facts arrive alone with a line saying why. Notes are capped too: at most
six an hour, thirty a day, and one per indicator a day; an alert whose note is over a cap goes
out alone. They are written in a thread of their own, ten at most waiting (one more is dropped
and logged), so no alert waits for a note, and the alerts of one moment still go out before
their notes. Each note logs `note usage: input=N output=N searches=N seconds=N` (tokens, web
searches, time) in the bot's log, and the brief's notes in the daily check's log, so the cost
is measured rather than guessed.

### The morning brief

`daily_check.sh` runs it as its last step, after the push and even when the check stopped early,
so it reports what that run did. It sends a message only when something got through or the
system needs attention:

- an outbound hit, added to the feed or only reported;
- an `ERROR` line (a failed push, a lint failure), a lookup quota stop, or a stop because the
  reputation service did not answer;
- no capture file for the day before, which means the receiver was down.

A single failed lookup (`error (HTTP 500)`, one `unreachable`) sends nothing; the weekly report
counts it. On any other morning the run logs `Nothing got through; no brief sent.` and sends
nothing, and the delivery marker still moves on. A run that fails before the check sends
`Daily check failed: <reason>` instead. When it is sent, the brief is one message about the
previous day: a title, one line for each device that reached an outbound hit, the errors, and a
footer.

- `Got through: <device> reached <indicator> (<n> engines flag it). Added to the feed; the
  gateway blocks it from its next fetch, within 30 minutes. Check that device.` for a hit that
  joined the feed (5+ engines);
- `Possibly bad: <device> reached <indicator> (<n> engines flag it). Not added. Check that
  device if the name is unfamiliar.` for one flagged by fewer;
- `ERRORS`: `no syslog capture for <day>` first when the receiver wrote nothing that day, then
  the run's error lines, five at most, then a count;
- a last line: lookups used of 500, the next re-check date, and the error count.

Each indicator added then gets its attacker note as a message of its own; the possibly-bad ones
do not. The counts that the brief used to carry (probes, sources sent to block, the blade
counts, the busiest sources, the rows entered) are in the weekly report. When there is no bot
token or chat id in the Keychain the brief is printed in the daily check's log instead
(`~/Library/Logs/spark-ioc-feed/daily-check.log`). `syslog/last-brief.json` records the feed
commit a delivered brief, or a quiet morning, covered. `python3 spark_brief.py` prints
yesterday's brief by hand, or the quiet line (`--date YYYY-MM-DD` for another day).

### The weekly report

Every Sunday at 09:30 `weekly_report.py` sends one Telegram message about every inbound attempt
the gateway blocked. Its week runs Sunday to Saturday: the seven capture days ending the
Saturday before the run. It holds:

- the verdict: `Nothing got through. No device reached a listed address.`, or one line each for
  what got through (an alert or an outbound hit added to the feed), what was blocked from a LAN
  device (check it), and what was only reported, each with its count and days;
- the totals: attempts blocked and distinct addresses;
- `What they tried`: a table of the biggest services (telnet, SSH, RDP, ping, recorders and so
  on), bad-reputation blocks, the busiest port with no name, and everything else;
- `Where from`: the top countries and busiest networks;
- `Who`: `Named attacker group: none found` (nothing the system can read names a group),
  research scanners as a share, and a Mirai-type pattern note when addresses tried telnet
  or the recorder port; everything else is unattributed;
- the busiest addresses, the feed's rows added and removed that week, how many of the seven daily
  checks finished and what stopped the rest, and any day with no capture.

Its sources: the week's capture (`syslog/spark-YYYY-MM-DD.log`, plain or compressed), the
alerts record `syslog/alerts.jsonl`, the daily check's log, and the feed's git history. Countries
and networks come from Team Cymru's bulk whois (one query, TCP 43, free, no key); when it cannot
be reached the report says so and goes on. It counts inbound blocks only, leaving out the
house's own WAN address. Unlike every other message of the bot, it is sent as Telegram HTML
(`parse_mode` HTML), so that its tables can be monospace; every value from the capture is
escaped. It takes no lock and writes nothing but the message and its log. The design is
`docs/system-design.md`, D16.

Setting it up, once: the bot token and chat id in the Keychain ("Setting it up" under
"Telegram: alerts, the morning brief and sending indicators" above), then install the agent
(edit the two paths in the plist first if the repository lives elsewhere). It runs through the
same `Python.app` as the other agents, so the Full Disk Access grant covers it:

```
cp launchd/com.spark-ioc-feed.weekly.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.spark-ioc-feed.weekly.plist
launchctl start com.spark-ioc-feed.weekly      # run it now instead of waiting for Sunday 09:30
```

`python3 weekly_report.py` alone prints the report without sending it (`--send` posts it). A run
missed while the Mac slept happens on wake; one missed while it was off is skipped, and
`launchctl start` makes it up. The log is `~/Library/Logs/spark-ioc-feed/weekly-report.log`; if
the report cannot be built, one line says `Weekly report failed: <error>; see weekly-report.log`.

### Quotas

The free key allows 500 lookups a day and 4 a minute. The daily check spends up to
400 of the day's 500 (`MAX_LOOKUPS` lowers that) and the 06:30 news check up to 40
(`MAX_CANDIDATES`, "News agent" below); your checks through the bot (one lookup per
indicator), each `/who` and each attacker note (one lookup each) share the remaining 60. While
a check is writing the feed (`syslog/.feed-lock` exists: the daily check until its push, the news
check from before its pull until its push, or the bot's own check), notes and `/who` do not ask
the reputation service, so they cannot push a check over the
4 a minute; their facts then say `Reputation service: skipped (a feed check is running)`. The
daily check gives the lock back before its brief, so the brief's notes do ask it. A lookup that still meets a
429 waits 61 seconds and tries once more; a second 429 is the quota stop: the check keeps the rows
it added and lists the indicators it did not check, to be sent again. A lookup the service does not
answer (a timeout, a refused or reset connection, a reply cut short) waits 10 seconds and tries once
more, then counts as `unreachable` for that indicator alone; three unanswered in a row end the check
the same way as the quota stop. The daily check's summary line then says `did not answer: N`, its
exit is 1 and the brief lists them among its errors. Nothing else the bot asks of
the public services is retried: a service that does not answer shows as `unavailable`, and a 404 is
read as its answer (`no record`, or for GreyNoise `GreyNoise: no record (not observed scanning)`).

### Limits

- Two full messages of 50 indicators sent back to back around 07:30 can hold the feed lock for
  about 26 minutes, longer than the twenty the daily check waits: that morning's run then fails
  and sends its notice. Send large batches at another time of day.
- A bot killed in the middle of a check (`kill -9`, a power cut) leaves `syslog/.feed-lock`
  behind. Until it is three hours old and taken over, the bot answers additions with "The daily
  check has been writing the feed for N minutes" and a daily check in that window waits and
  fails. `rmdir syslog/.feed-lock` clears it by hand.
- An alert Telegram refuses (an outage, a rate limit) is logged in the bot's log and not sent
  again; it is still in `syslog/alerts.jsonl`, which records an alert as it goes out, so the
  weekly report counts it.

### Rotating the logs

The scripts never rotate `~/Library/Logs/spark-ioc-feed/*.log`. macOS's `newsyslog` can: install
this entry once, with your user name for `<you>` (it rotates a log past 10 MB, keeping five):

```
sudo tee /etc/newsyslog.d/spark-ioc-feed.conf <<'EOF'
# logfilename                                    [owner:group]  mode count size(KB) when flags
/Users/<you>/Library/Logs/spark-ioc-feed/*.log   <you>:staff    644  5     10240    *    GN
EOF
```

The daily check's log is opened afresh by every run. The receiver and the bot keep theirs open
through launchd, so after a rotation they go on writing to the renamed file until they next
start: restart them then (`launchctl kickstart -k gui/$(id -u)/com.spark-ioc-feed.telegram`,
and the same with `com.spark-ioc-feed.syslog`). The entry leaves the rotated files uncompressed
for that reason.

## News agent: indicators from the week's public reporting

`news_agent.py` asks Claude (Opus 5.5 with web search and web fetch) which network indicators the
last seven days of public security reporting name, keeps the home-relevant ones, and lets the
reputation service decide; `news_check.sh` does that through `launchd/com.spark-ioc-feed.news.plist`
and commits what the service confirms. The job wakes every morning at 06:30. Claude is asked once a
week, on Sunday, or on the next mornings while the week is still unread; the other mornings only look
up what is waiting. The design and the reasons are in `docs/system-design.md`, D7, D15 and D17.

Home-relevant, to the agent: consumer phishing (banks, parcel and tax portals, streaming
services, marketplaces), the delivery and command-and-control of commodity malware that runs on
home devices (info-stealers, Android banking trojans, router and camera botnets), fake installers
and updates, scam and tech-support domains. Not: enterprise-only and state-actor infrastructure,
file hashes (the gateway blocks by network indicator), abused legitimate services, victims'
names, anything reported more than seven days ago.

The model names candidates; this repository's code decides what reaches the reputation service;
the service decides what reaches the feed:

- `vt_check.classify` keeps IPs, domains and URLs (defanged forms accepted) and drops hashes and
  anything else.
- Out go names under the vendor suffixes (`spark_logs.ALLOWED_SUFFIXES` and `syslog/allow.txt`),
  the bare apexes of shared platforms (`netlify.app`, `pages.dev`, …), the hosts this system
  needs (the `feed_lint.py` list), private and reserved addresses, candidates with no report date
  or one more than seven days old, duplicates, values already in the feed, names and URL hosts
  that are private (`router.lan`, `nas.local`, `http://192.168.1.1/…`), and anything
  `syslog/checked.json` (the daily check's cache) or
  `syslog/news-checked.json` (this job's) shows looked up within the last three days.
- What is left goes on a waiting list, `syslog/news-waiting.json`. Each morning takes at most 40
  from it: the new reports' names first, newest report first, then names never looked up, then
  second looks, nearest the bar first. They are written to `syslog/news-<date>.txt` as
  `indicator<TAB>label`, the `vt_check.py -f` format, so you can run them by hand. The label is
  `News <report date> <theme>`: the theme is a few words from the model reduced to plain words
  (letters, digits, hyphens, apostrophes) and cut at 60 characters; a host, URL, date or the
  outlet's name never survives, and a theme that reads like one of the feed's own notes is
  dropped whole. The source URLs are printed in the run log only, so no feed row names a
  publication.
- `python3 news_agent.py --check syslog/news-<date>.txt` looks them up exactly as `vt_check.py -f`
  would (3 engines for a domain or URL, 5 for an IP) and records every verdict in
  `syslog/news-checked.json`, so the following days skip them. It never writes the daily check's
  `syslog/checked.json`: a clean verdict there would keep the daily check from looking that
  destination up for thirty days, and a reported indicator is often clean in the lookup the first
  day and flagged a week later. With `--dry-run` nothing is recorded or written.
- An indicator under the bar, or unknown to the service, is looked up again 1, 3 and 6 days after its
  first lookup, and is added the first time it passes. The bar stays the same. After the third look it
  leaves the list. A name over the day's 40, or one whose lookup got no answer, waits for the next
  mornings, for up to seven days.

Setting it up, once:

1. Both keys in the login Keychain: `VT_API_KEY` ("Daily check on this Mac" above) and
   `ANTHROPIC_API_KEY` ("Setting it up" under Telegram, step 5).
2. A dry run by hand, which reads the week's reporting, looks the candidates up and commits and
   pushes nothing (the feed and the caches are left as they were):
   ```
   DRY_RUN=1 bash news_check.sh
   ```
3. Install the agent (edit the two paths in the plist first if the repository lives elsewhere).
   It runs through the same `Python.app` as the other agents, so the Full Disk Access grant
   covers it:
   ```
   cp launchd/com.spark-ioc-feed.news.plist ~/Library/LaunchAgents/
   launchctl load ~/Library/LaunchAgents/com.spark-ioc-feed.news.plist
   launchctl start com.spark-ioc-feed.news      # run it now instead of waiting for 06:30
   ```

What a run does:

- The model call runs first and outside the feed lock, so the bot is not held up while Claude
  reads. Then the lock is taken under the daily check's rules (wait up to twenty minutes, take
  over a lock older than three hours), `git pull`, `feed_lint.py`, the lookups, `feed_lint.py`
  again, a commit of `spark-ioc-feed.csv` only, `Add N indicators from news <date>`, a push, and
  the lock is given back. A morning with nothing to look up takes no lock, sends nothing and ends.
- A reply that opened no page and named nothing is an unread week, not a quiet one. Claude is asked
  once more after 30 seconds, and if that reply is the same the run fails with `the model opened no
  report in two tries; it asks again tomorrow`. The lookups that are due go on all the same, here and
  after any other failed model call.
- It sends no brief; the weekly report counts the feed's rows added that week, news rows among them.
- Everything is logged to `~/Library/Logs/spark-ioc-feed/news-check.log`: the agent's one
  `news usage: input=N output=N searches=N fetches=N seconds=N` line for each call (what it cost:
  $1.24 on average over the first 33), `N candidates for lookup from M named
  (dropped: 2 vendor domain, 1 older than 7 days, …)` with one line per candidate and its
  source, or `The week's reports were read on <date>; the model is not asked`; then
  `40 to look up today (40 new); 22 more on the waiting list`, the lookups as `vt_check.py` prints
  them, `News check: 2 added, 3 clean`, `<indicator> passed the bar 3 days after its first lookup
  (…)` for one a later look added, `Committed: …`, `Pushed to origin/main`, `News check done`.
- A run that fails sends one Telegram line, `News check failed: <reason>` (printed in the log
  without a bot token), raises a macOS notification and exits 1. The reasons: no
  `ANTHROPIC_API_KEY` in the Keychain; the model call failed (an error after one retry, a
  refusal, a reply cut short or without the candidates list; the log has the detail); the model
  opened no report in two tries; the feed on
  main fails its lint (fix `spark-ioc-feed.csv`, nothing was looked up); no `VT_API_KEY`; the
  lookup quota reached, or the service refused the key, did not answer (three lookups in a row
  unanswered end the check) or some lookups failed (in each case
  the rows done so far are committed and pushed first; the rest stay on the waiting list for the
  next morning); the feed locked for over twenty minutes; a pull or
  push that failed (the commit stays local and the next run pushes it).
- By hand: `MAX_CANDIDATES=10 bash news_check.sh` lowers the day's 40, and the rest wait;
  `ASK=1 bash news_check.sh` asks Claude for a new reading in a week already read;
  `python3 news_agent.py` alone writes today's candidates file and prints them, their labels and
  sources, without a lookup; `python3 news_agent.py --check syslog/news-<date>.txt --dry-run`
  previews the lookups.

## Keeping the feed fresh

Attacker infrastructure rotates: command-and-control servers are re-leased within weeks,
so a static blocklist slowly fills with addresses that the reputation service no longer flags and that
may by now serve legitimate traffic. `--recheck` re-verifies the rows the script added:

```
python3 vt_check.py --recheck --dry-run      # list what would change, write nothing
python3 vt_check.py --recheck                # IPs checked 60+ days ago, domains and URLs 180+, unchecked rows 90+
python3 vt_check.py --recheck --max-age 30   # every type, 30+ days ago (0 = every row)
python3 feed_lint.py && git commit -am "Re-verify stale indicators" && git push
```

- Rows are looked up one every 15 s, and only once due for their TYPE, read from the dates
  in COMMENT: IPs 60 days after their `confirmed YYYY-MM-DD` note (attacker servers
  are re-leased within weeks), domains and URLs 180 (domains drop and get re-registered on a
  scale of months), rows `added unchecked YYYY-MM-DD` 90 days after that,
  hashes never (a malicious file stays malicious, so a hash can never block something
  legitimate). An IP carrying `seen in Spark logs YYYY-MM-DD`, which the daily check writes
  for every feed IP that probed the WAN, is in addition never due before 180 days after that
  sighting: a probe of this network is first-hand evidence, and the number of engines that flag
  a scanner decays while the scanning goes on. `--max-age DAYS` applies DAYS to every row's own
  date, hashes included. Rows with no date at all (hand-written ones) are never touched.
- Rows still flagged by enough engines (3, or 5 for IPs, unless `--min-malicious` says
  otherwise) get a fresh `confirmed` date and CONFIDENCE in place; rows that fell below are
  removed.
- The header line, the order of the rows and every other row stay exactly as they are.
- The file is rewritten after every change, so if the daily quota runs out (or you press
  Ctrl-C) it is left consistent. Refreshed rows carry today's date and are skipped next time,
  so running the command again the next day resumes where it stopped.

### Monthly re-check on GitHub Actions

`.github/workflows/recheck.yml` runs `--recheck` on the 1st of every month (or on demand
from the Actions tab, optionally with a `--max-age` override), renders `unifi-blocklist.txt`
from the result and commits both. It does nothing until
the repository has a `REPUTATION_API_KEY` secret: Settings → Secrets and variables → Actions →
New repository secret. A full run takes about 15 s per stale row, within the free key's
500 lookups a day; if it stops early the rows done so far are still committed and the job
is marked failed so GitHub notifies you. Note that GitHub pauses scheduled workflows in
repositories with no activity for 60 days.

Tests: `python3 -m unittest`

## License

The code (the scripts, the workflows and the LaunchAgent files) is under the MIT License,
see `LICENSE`. The feed files, `spark-ioc-feed.csv` and `unifi-blocklist.txt`, are released
under CC0 1.0, a public domain dedication, see `LICENSE-DATA`: point any gateway, DNS filter
or aggregator at them, merge their rows into your own list, no conditions and no credit
required. The rows are facts the checks above confirmed, not works of authorship, and CC0
removes any doubt about that. Both texts disclaim warranty: this is one household's
blocklist, read the `COMMENT` column and keep your own exceptions.
