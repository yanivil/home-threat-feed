# Alerts Only for What Got Through, and a Weekly Report (D16) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Live alerts and morning messages only for what got through (or needs the owner), outbound hits at 5+ engines added to the feed, and one Sunday chat message reporting every blocked attempt of the week.

**Architecture:**
- The live watcher (`capture_watcher.py`) changes which rows alert. It holds a feed hit for a minute to learn whether a block followed it, prefixes every alert with its verdict, and records each alert it sends in `syslog/alerts.jsonl`.
- The daily check (`spark_logs.py`, `daily_check.sh`, `spark_brief.py`) adds strong outbound hits to the feed and records every hit. It sends the brief only when something got through or failed.
- A new `weekly_report.py`, run by its own Sunday LaunchAgent, reads the week's capture, `alerts.jsonl`, the daily check's log and the feed's git history. It resolves the sources with one bulk whois query and sends one HTML-formatted Telegram message.

**Tech Stack:** Python 3.9 standard library (`socket`, `html`, `json`, `re`, `subprocess`), Telegram Bot API, Team Cymru bulk whois (TCP 43), launchd, bash, `unittest`.

**Spec:** `docs/system-design.md`, decision D16 (approved by the owner 2026-12-08). It amends D6 (live alerts and the brief), D13 (quiet inbound) and the daily check of D3/D9. Read D16 in full before any task.

## Global Constraints

- **Language.** Python 3.9 standard library only. Every module must also run under `python3 -I`.
- **Tests.** Both runs stay green from the worktree root: `python3 -m unittest 2>&1 | tail -3` and `python3 -I -m unittest 2>&1 | tail -3`. There were 658 tests at the start.
- **Test isolation.** No test touches the network, the real Keychain, the real `~/Library/Logs`, or the real `syslog/`. Fake the whois socket, Telegram (`http=`) and git repositories in temporary directories.
- **Feed lint.** `python3 feed_lint.py spark-ioc-feed.csv` stays clean, and a row the check adds must pass it.
- **Public repo.** It holds no real address, name, hostname, MAC, device or gateway name.
  - Fixtures use the ranges the tests already use: 185.1.2.x, 198.51.100.x, 203.0.113.x, 192.168.x, 10.x.
  - `vt_check.classify` refuses TEST-NET values, so use 185.1.2.x wherever a value reaches it.
  - The house's WAN address is learned at run time, never written down.
- **No lookup service named publicly (D12).** README, CHANGELOG, Telegram texts and feed rows say "reputation service" and "engines". Team Cymru may be named (D16 names it).
- **Telegram formatting.** Messages are plain text, except the weekly report, which is sent with `parse_mode` `HTML`.
- **Message size.** No message may exceed `telegram_api.MESSAGE_LIMIT` (4096) characters.
- **Exact texts.** Wording in quotes below is exact. Copy it verbatim; `<…>` marks a value.
- **Commits.**
  - Commit only the task's own files, on branch `d16-alerts-weekly`.
  - Each message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - Never push, never merge to main, never touch the main checkout. That happens on the owner's word, after the plan.
- **Worktree hook.** In this worktree a hook refuses some Bash forms:
  - `git -C`;
  - `cd <dir> && git`;
  - `$(…)` in option positions;
  - heredoc Python;
  - inline `awk`;
  - loops around git.

  Run `git` bare from the worktree directory. For anything longer, write a script to the scratchpad and run it as `python3 /abs/path.py`.

## Review Focus

1. **A bot restart within the minute a feed hit is held.** `launchctl kickstart -k` after a merge stops the watcher with a hit pending. Expected: the held alert goes out when `follow()` stops, not lost. Pinned by `test_a_held_feed_alert_is_sent_when_the_watcher_stops` (Task 6).
2. **A capture day missing inside the report's week** (the receiver was down). Expected: the report still goes out, counts what exists, and names the missing days. Pinned by `test_a_missing_capture_day_is_named_and_the_rest_counted` (Task 8).
3. **A cut or hand-edited line** in `syslog/alerts.jsonl` or in the daily check's log. Expected: that line is skipped and the report still goes out. Pinned by `test_malformed_alert_lines_are_skipped` and `test_a_run_cut_short_in_the_log_is_not_finished` (Task 8).
4. **An outbound hit at 5+ engines on a never-block host** (or a shared platform's bare apex). Expected: reported, not added, so the lint never fails the run. Pinned by `test_a_strong_hit_on_a_never_block_host_is_reported_not_added` (Task 2).
5. **Hostile strings in the weekly message**, such as a network name carrying `<`, `&` or a 200-character name. Expected: escaped, cut to 40 characters, and the whole message under 4096 characters. Pinned by `test_inserted_text_is_escaped_and_the_message_fits` (Task 8).

---

### Task 1: `send_message` takes an optional `parse_mode`

**Files:**
- Modify: `telegram_api.py` (`Telegram.send_message`)
- Test: `tests/test_telegram_api.py` (class `SendMessageTest`)

**Interfaces:**
- Produces: `Telegram.send_message(text, parse_mode=None) -> list[int]`.
  - With `parse_mode` set, the payload carries `"parse_mode": parse_mode`, and a text longer than `MESSAGE_LIMIT` raises `TelegramError("message over the limit")` before any call, because a cut would break the markup.
  - Without it, behaviour is unchanged.

- [ ] **Step 1: Write the failing tests**

```python
def test_parse_mode_is_sent_when_given(self):
    http = FakeHttp((200, {"ok": True, "result": {"message_id": 7}}))
    telegram_api.Telegram("T", 42, http=http).send_message("<b>x</b>", parse_mode="HTML")
    self.assertEqual(http.calls[0][1]["parse_mode"], "HTML")

def test_plain_messages_carry_no_parse_mode(self):
    http = FakeHttp((200, {"ok": True, "result": {"message_id": 7}}))
    telegram_api.Telegram("T", 42, http=http).send_message("x")
    self.assertNotIn("parse_mode", http.calls[0][1])

def test_a_formatted_message_over_the_limit_is_refused_unsent(self):
    http = FakeHttp((200, {"ok": True, "result": {"message_id": 7}}))
    with self.assertRaises(telegram_api.TelegramError):
        telegram_api.Telegram("T", 42, http=http).send_message("x" * 4097, parse_mode="HTML")
    self.assertEqual(http.calls, [])
```

Adapt `http.calls[0][1]` to however `FakeHttp` records the payload in that file.

- [ ] **Step 2: Run them and confirm they fail.** Run `python3 -m unittest tests.test_telegram_api -v 2>&1 | tail -5`. Expected: three failures or errors.
- [ ] **Step 3: Implement `send_message(text, parse_mode=None)`.** Update its docstring.
- [ ] **Step 4: Run `tests.test_telegram_api`.** Expected: all pass.
- [ ] **Step 5: Commit.** Message: `telegram_api: optional parse_mode for one formatted message`.

---

### Task 2: Outbound hits at 5+ engines join the feed; every hit is recorded

**Files:**
- Modify: `vt_check.py` (new `append_row`; `run()` and `add_trusted()` use it)
- Modify: `spark_logs.py` (`OUTBOUND_ADD_MIN`, `ALERTS_NAME`, `append_alert`, `check()`, `main()`, the module docstring)
- Test: `tests/test_vt_check.py`, `tests/test_spark_logs.py`

**Interfaces:**
- Produces `vt_check.append_row(feed_path, row) -> None`. It appends `row + "\n"`, adding a newline first when the file does not end in one.
  - This is the exact behaviour now inlined twice in `run()` and `add_trusted()`. Replace both with it.
- Produces `spark_logs.OUTBOUND_ADD_MIN = 5`.
- Produces `spark_logs.ALERTS_NAME = "alerts.jsonl"`.
- Produces `spark_logs.append_alert(directory, record) -> None`.
  - It appends `json.dumps(record, sort_keys=True) + "\n"` to `Path(directory) / ALERTS_NAME` and creates the file when missing.
  - `OSError` propagates; callers decide.
- `check()`: each `report["outbound_hits"]` item becomes `(indicator, ratio, devices, hosts, added)`, where `added` is a bool.
  - `added` is True when the hit's malicious count (from `RATIO_RE` on the ratio) is ≥ `OUTBOUND_ADD_MIN`.
  - It must also pass the feed-safety check: `feed_lint.never_block_problem(value, ioc_type)` is None, and the indicator is not itself in `vt_check.SHARED_PLATFORMS`.
  - The row added is exactly the one `vt_check.run` built for the dry run, the text after `" -> "` in the `would-add` detail. It carries the label `Outbound destination - Spark syslog <today>` and the note `confirmed <today>`.
  - Import `feed_lint` inside `check()`, because `feed_lint` imports `spark_logs` and a top-level import would be circular.
- `main()` prints each hit as `f"OUTBOUND HIT  {indicator}  ({ratio})  reached by {', '.join(devices)}  {'added' if added else 'reported'}"`.
  - The family hosts line stays.
- `main()` then appends one record per hit with `append_alert(args.dir, {...})`.
  - The record holds `time` (now, ISO, seconds), `source` `"daily"`, `kind` `"added"` or `"reported"`, `device` (devices joined by `", "`), `indicator`, `action` `""` and `engines` (int).
  - On `OSError` it prints `warning: could not record the hit in <path>: <e>` and carries on.

- [ ] **Step 1: Write the failing tests** in `tests/test_spark_logs.py`, using the existing `check()` harness and fake fetch.
  - `test_an_outbound_hit_at_five_engines_is_added_with_the_outbound_label`:
    - A name hit at 5/90 and an address hit at 6/90 are both in the feed afterwards.
    - Each row's COMMENT equals `f"Outbound destination - Spark syslog {TODAY} - confirmed {TODAY}"`.
    - Both report items end in `True`.
  - `test_an_outbound_hit_at_three_or_four_engines_is_reported_only`: a name hit at 4/90 is not in the feed, and its item ends in `False`.
  - `test_a_strong_hit_on_a_never_block_host_is_reported_not_added`:
    - A hit on `api.telegram.org` at 9/90 is not added and its item ends in `False`.
    - `feed_lint.lint` (or `main` on the feed) stays clean.
    - The fixture must let the lookup happen. Pass `allow=frozenset()`, so the vendor suffix list does not skip it first.
  - `test_main_prints_added_or_reported_on_each_hit_line`:
    - With `check` patched to return one added hit and one reported hit, the printed lines end `  added` and `  reported`.
  - `test_main_records_each_hit_in_alerts_jsonl`:
    - After `main`, `<dir>/alerts.jsonl` holds two JSON lines with `source` `"daily"`, kinds `"added"` and `"reported"`, and the engine counts.
  - `test_append_alert_appends_one_json_line_each`.
- [ ] **Step 2:** Add `test_append_row_adds_the_missing_final_newline_first` in `tests/test_vt_check.py`.
- [ ] **Step 3: Run them and confirm they fail.** Run `python3 -m unittest tests.test_spark_logs tests.test_vt_check 2>&1 | tail -5`. Expected: the new tests fail.
- [ ] **Step 4: Implement.**
  - `check()`'s docstring and the module docstring say that outbound hits at `OUTBOUND_ADD_MIN`+ engines are added and the rest reported.
  - Update existing tests that unpack four-item hits or expect `<- check these devices`. Edit only their expectations.
- [ ] **Step 5: Run both unittest runs and confirm all pass.**
- [ ] **Step 6: Commit.** Message: `Add outbound hits flagged by 5+ engines to the feed and record every hit`.

---

### Task 3: The daily check's commit message and header for outbound rows

**Files:**
- Modify: `daily_check.sh` (commit message block; header comment)
- Test: `tests/test_daily_check.py` (`STUB_SPARK_LOGS` and new tests)

**Interfaces:**
- Consumes: from Task 2, the row COMMENT prefix `Outbound destination - Spark syslog` and the hit line ending `added`/`reported`.

**Commit message decision:**
- Let `outbound` be the number of added lines in `git diff -U0 -- "$FEED"` that contain `Outbound destination - Spark syslog`.
- When `removed` is 0 and `outbound` is 0, the message stays as it is today.
- When `removed` is 0 and `outbound` > 0, the message is `Add <added> indicator<s> mined from the Spark's syslog, each flagged by 5+ engines (<outbound> reached from the LAN)`.
- The `Update the feed … (+a/-r lines)` branch is unchanged.

**Header comment:**
- Step 3 of the header says outbound hits at 5+ engines are added and the rest reported.
- Step 5 says the brief is sent only when something got through or failed.
- Replace the "Every run ends with one Telegram message" paragraph with the D16 rule: a quiet run sends nothing, a failure still sends its notice.
- Replace the line "Outbound hits are only reported there…" to match.

- [ ] **Step 1: Write the failing test.**
  - Extend `STUB_SPARK_LOGS` with `STUB_ADD_OUTBOUND`. It writes rows like the inbound ones, but with the COMMENT `Outbound destination - Spark syslog 2026-10-21 - confirmed 2026-10-21` and values `185.1.6.<i>`.
  - The stub's hit lines end `  reported`.
  - `test_outbound_rows_get_their_own_commit_message`: with `STUB_ADD=1 STUB_ADD_OUTBOUND=1`, the last commit subject is `Add 2 indicators mined from the Spark's syslog, each flagged by 5+ engines (1 reached from the LAN)`.
- [ ] **Step 2: Run it and confirm it fails.** Run `python3 -m unittest tests.test_daily_check -k outbound_rows 2>&1 | tail -3`.
- [ ] **Step 3: Implement it in `daily_check.sh`.** Use plain `grep -c`, and keep `bash -n daily_check.sh` clean.
- [ ] **Step 4: Run `tests.test_daily_check` and confirm all pass.** Existing message tests are unchanged.
- [ ] **Step 5: Commit.** Message: `daily_check.sh: name outbound additions in the feed commit`.

---

### Task 4: The morning brief goes out only when needed

**Files:**
- Modify: `spark_brief.py` (module docstring, `HIT_RE`, `parse_run_log`, `render`, `compose`, `main`; delete the code that only the removed sections used)
- Modify: `news_agent.py`, only the comment at line 68 that names `spark_brief.origin`, if `origin` is deleted
- Test: `tests/test_spark_brief.py`, `tests/test_daily_check.py`

**Interfaces:**
- Consumes: Task 2's hit line.
- Produces `HIT_RE = re.compile(r"OUTBOUND HIT  (\S+)  \((.*?)\)  reached by (.*?)  (added|reported)$")`.
  - `parse_run_log()["outbound_hits"]` items become `(indicator, ratio, devices, verdict)`, where `verdict` is `"added"` or `"reported"`.
- Produces `QUIET = "Nothing got through; no brief sent."`.
- Produces `alarms(run) -> list[str]`: the error lines that call for a message, meaning every error except a single failed lookup (`LOOKUP_ERROR_RE` matches).
  - A quota stop still alarms through `Lookup quota reached`, and an unreachable stop through `The reputation service did not answer`.
  - So does `no syslog capture for <day>`, which `compose` inserts as today.
- Produces `compose(day, capture_dir, feed_path, run_log_text, today) -> str | None`. It returns None when there are no outbound hits and `alarms(run)` is empty.
- Produces `render(day, run, next_due, lookups_quota=LOOKUPS_QUOTA) -> str`, in this order:
  - The title, `f"Spark brief — {day:%a} {day.isoformat()}"`, then a blank line.
  - One line per (hit, device):
    - `added`: `f"Got through: {device} reached {indicator} ({n} engines flag it). Added to the feed; the gateway blocks it from its next fetch, within 30 minutes. Check that device."`
    - `reported`: `f"Possibly bad: {device} reached {indicator} ({n} engines flag it). Not added. Check that device if the name is unfamiliar."`
    - `n` is the malicious count from the ratio.
  - `ERRORS` exactly as today (`_error_lines`, `ERROR_LINES`).
  - The footer exactly as today.
  - SENT TO BLOCK, OUTBOUND HIT —, THREAT PREVENTION, TOP PROBING SOURCES, INDICATORS ENTERED, the "Probes dropped" line and "System log" are gone.
- `main()` decides between a quiet morning and a brief:
  - When `compose` returns None, it prints `QUIET`, calls `record_delivery(marker, head)` (D16: the marker advances on a quiet morning too) and returns 0.
  - Otherwise it sends as today. Afterwards it calls `send_notes` for the indicators of the `added` hits only, no longer for `run["added"]`.
- Cleanup: delete every function and constant in `spark_brief.py` left without a caller anywhere in the repository (check with `grep -rn`), with their tests. Expect `attacks`, `entered`, `origin`, `TOP` and `committed_rows`/`read_marker`/`ADDED_WINDOW`/`SHA_RE` if nothing else reads them.
  - Keep `record_delivery`, `head_commit`, `MARKER_NAME`, `_count`, `BLADE_NAMES`, `next_recheck`, `_fields`, `_git`, `parse_run_log` and `send_notice`. Other modules, or Task 8, use them.

- [ ] **Step 1: Write the failing tests** in `tests/test_spark_brief.py`.
  - `test_a_quiet_run_sends_nothing_and_says_so`: `main(["--send", "--run-log", <log with only the totals line>])` with a capture present. Telegram gets no call; stdout holds `Nothing got through; no brief sent.`; the marker file is written; exit 0.
  - `test_a_single_failed_lookup_sends_nothing`: a run log with `x.example: error (HTTP 500 )` → `compose` returns None.
  - `test_each_alarm_sends_the_brief`, one subTest each. Each of these → `compose` returns a text that holds the line:
    - `ERROR: git push failed…`
    - `Lookup quota reached; rerun tomorrow for the rest.`
    - `The reputation service did not answer; rerun tomorrow for the rest.`
    - a traceback
    - a missing capture
  - `test_an_added_hit_reads_got_through`: the run log line `OUTBOUND HIT  c2.example.net  (Domain 9/94 malicious)  reached by 192.168.2.121, 192.168.2.122  added` gives two `Got through: 192.168.2.12x reached c2.example.net (9 engines flag it). Added to the feed; …` lines.
  - `test_a_reported_hit_reads_possibly_bad`: the line uses the exact text above.
  - `test_the_brief_holds_no_attack_sections`: none of `SENT TO BLOCK`, `TOP PROBING`, `THREAT PREVENTION`, `INDICATORS ENTERED`, `Probes dropped` appear.
  - `test_notes_follow_added_hits_only`: with one `added` and one `reported` hit plus an inbound `x: added (IP 7/94 malicious)` line, `send_notes` gets only the added hit's indicator.
- [ ] **Step 2: Run them and confirm they fail.** Run `python3 -m unittest tests.test_spark_brief 2>&1 | tail -5`.
- [ ] **Step 3: Implement, and remove what has no caller.** Rewrite or delete the existing tests of removed sections. The report lists what was deleted.
- [ ] **Step 4: Update `tests/test_daily_check.py`.**
  - Every test that runs the real brief must expect `Nothing got through; no brief sent.` on a clean run, or the brief on hits or errors.
  - Add `test_a_clean_run_logs_that_nothing_got_through`.
  - Delete `test_consecutive_briefs_do_not_count_a_row_twice` if `committed_rows` went.
- [ ] **Step 5: Run both unittest runs and confirm all pass.**
- [ ] **Step 6: Commit.** Message: `Send the morning brief only when something got through or failed`.

---

### Task 5: Live detections alert only when they got through (or a LAN device called a known-bad host)

**Files:**
- Modify: `capture_watcher.py` (`ALERT_ACTIONS`, new `BLOCKING_ACTIONS`, `Alert`, `_match`, `_describe`, `gate`, `_deliver`, docstrings)
- Test: `tests/test_capture_watcher.py`, `tests/test_telegram_bot.py`

**Interfaces:**
- Constants:
  - `ALERT_ACTIONS = frozenset({"detect"})`.
  - `BLOCKING_ACTIONS = frozenset({"prevent", "drop", "reject", "block"})`.
- `Alert` gains a last field `verdict`: `Alert = namedtuple("Alert", "kind device indicator action entry note late verdict", defaults=(None, False, "through"))`. `verdict` is `"through"` or `"blocked"`.
- `_match` for a TP detection (`spark_logs.is_tp_detection`) that is not LAN-only and not `_quiet_inbound`:
  - Action `detect` → `Alert(..., verdict="through")`, with its note as today (`_note_target`).
  - Action in `BLOCKING_ACTIONS`, `ProductName` in `NOTE_BLADES`, outbound (the external end is the destination) and a private source (`spark_logs._ip(src).is_private`) → `Alert(..., verdict="blocked")`, with the note on the destination.
  - Every other action or blade → None.
- `_describe` prefixes the text: `"Got through: "` for `through`, `"Blocked, check this device: "` for `blocked`.
  - A detection keeps today's text after the prefix.
  - `describe` still puts `late: ` first.
- `gate(alerts, late=False)` treats an alert as late when `late or alert.late`.
- `_deliver(items)` appends one record per `Alert` in `items` to `self.capture_dir / spark_logs.ALERTS_NAME` through `spark_logs.append_alert`:
  - `time`: `datetime.fromtimestamp(self.clock())`, ISO, seconds.
  - `source`: `"live"`.
  - `kind`: the verdict.
  - `device`, `indicator`, `action` (as sent).
  - `engines`: `None`.
  - The records go out before `self.alert(items)`.
  - An `OSError` is logged once through `self.log`, like `position_failed`, and never stops delivery.
- Feed alerts (`kind == "feed"`) are untouched here. Task 6 holds them. Until then they keep alerting at once, with the verdict `blocked` when their action is in `BLOCKING_ACTIONS`, so the tree stays green between tasks.

- [ ] **Step 1: Write the failing tests** in `tests/test_capture_watcher.py`, using the existing fixtures.
  - `test_a_prevented_inbound_detection_no_longer_alerts`: `scan([INBOUND_PREVENTED])` → `[]`.
  - `test_a_detect_action_alerts_got_through`:
    - `scan([OUTBOUND_DETECTED])` → one alert with `verdict == "through"`.
    - `describe(alert)` starts with `Got through: `.
  - `test_a_blocked_anti_bot_call_from_a_lan_device_alerts_check_this_device`:
    - `scan([OUTBOUND_BOT])` → one alert with `verdict == "blocked"` and `note == "c2.example.org"`.
    - `describe` starts with `Blocked, check this device: `.
  - `test_a_blocked_protocol_anomaly_stays_quiet`: `scan([OUTBOUND_IPS])` → `[]`.
  - `test_each_sent_alert_is_recorded_in_alerts_jsonl`:
    - After a pass through `_pass`/`follow` (or `gate` and `_deliver`) of `OUTBOUND_DETECTED`, `<dir>/alerts.jsonl` holds one line.
    - The line has `source == "live"` and `kind == "through"`.
  - `test_a_record_that_cannot_be_written_is_logged_once_and_the_alert_still_goes`.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.**
  - Update the existing tests in `tests/test_capture_watcher.py` and `tests/test_telegram_bot.py` whose fixtures change outcome under D16, for example `INBOUND_PREVENTED`, `OUTBOUND_IPS` and `OUTBOUND_VIRUS`/`OUTBOUND_BOT` texts.
  - Change only their expectations, and list them in the report.
- [ ] **Step 4: Run both unittest runs and confirm all pass.**
- [ ] **Step 5: Commit.** Message: `Live alerts only for detections that got through or a LAN device calling a known-bad host`.

---

### Task 6: Hold a feed hit for a minute to learn whether it was blocked

**Files:**
- Modify: `capture_watcher.py` (`FEED_HOLD`, `Watcher.__init__`, `scan`, new `release`, `_pass`, `follow`, `_describe`, docstrings)
- Modify: `telegram_bot.py`, only if a call site needs it. `on_alerts` should need no change.
- Test: `tests/test_capture_watcher.py`, `tests/test_telegram_bot.py`

**Interfaces:**
- Consumes: Task 5's `Alert.verdict`, `BLOCKING_ACTIONS`, `gate` with `alert.late`, `_deliver` recording.
- Produces `FEED_HOLD = 60`, in seconds of the watcher's `clock`.
- Produces `Watcher.held`: a dict `(device, target) -> {"alert": Alert, "since": float, "blocked": bool}`.
- `scan(lines, catch_up=False, first_line=1, late=False)` no longer returns feed alerts. For a feed-member row, not in `catch_up`, keyed `("feed", device, target)`:
  - If `(device, target)` is held, it updates the entry. `blocked |= action in BLOCKING_ACTIONS`, and a blocking row replaces the held alert's `action` and `entry`, so the message shows the block.
  - Else, if `self._due(key)`, it holds a new entry. Its `since` is the clock now, `blocked` is the row's own, and `late=late` is set on the alert.
  - Else it does nothing (cooling down).
  - Counting (`self.counts`) is unchanged.
- Produces `release(force=False) -> list[Alert]`. It pops each held entry whose `clock() - since >= FEED_HOLD` (every entry when `force`), oldest first, and returns `alert._replace(verdict="blocked" if blocked else "through")`.
- `_pass` calls `scan(..., late=mode == "late")` for each part, then adds `self.gate(self.release())` once at the end.
- The idle branch of `follow` delivers `self.gate(self.release())` instead of `self.gate([])`.
- The `finally` of `follow` delivers `self.gate(self.release(force=True))` before closing.
- `_describe` for `feed`:
  - `through`: `f"Got through: {at} — {device} reached {indicator} ({label}) — {action}; {n}× today"`
  - `blocked`: `f"Blocked, check this device: {at} — {device} tried to reach {indicator} ({label}) — {action}; {n}× today"`

- [ ] **Step 1: Write the failing tests.**
  - `test_an_accepted_feed_hit_with_no_block_is_got_through_after_the_hold`:
    - `scan([OUTBOUND_TO_FEED_IP])` → `[]`.
    - `release()` at +59 s → `[]`.
    - At +60 s → one alert with `verdict == "through"`.
    - `describe` starts `Got through: `.
  - `test_an_accept_then_a_block_within_the_hold_is_blocked_check_this_device`:
    - The accept row, then the same device and destination with `Action="drop"` 10 s later.
    - One alert at +60 s, with `verdict == "blocked"` and `action == "drop"`.
  - `test_a_block_then_an_accept_within_the_hold_is_still_blocked`: the reverse order gives the same result.
  - `test_a_block_after_the_hold_starts_a_new_alert_only_after_the_cooldown`:
    - A block row at +61 s, after the first alert went out, raises nothing until `COOLDOWN` has passed.
  - `test_a_held_feed_alert_is_sent_when_the_watcher_stops` (Review Focus 1):
    - `follow()` in a thread, as the existing follow tests do, with the feed row written.
    - Stop the thread before `FEED_HOLD`.
    - `alerts` holds the alert, `verdict == "through"`.
  - `test_feed_rows_written_while_the_watcher_was_down_are_held_and_sent_late`:
    - Rows from the late part come out of `release()` with `late=True` and no note.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.**
  - Update the existing feed-alert tests in both test files: advance the fake clock by `FEED_HOLD` and call `release()`, or let `follow` idle past it.
  - Change only their expectations.
- [ ] **Step 4: Run both unittest runs and confirm all pass.**
- [ ] **Step 5: Commit.** Message: `Hold a feed hit for a minute so the alert says whether the gateway blocked it`.

---

### Task 7: `weekly_report.py`: the week's inbound blocks and who sent them

**Files:**
- Create: `weekly_report.py` (counting and whois half)
- Test: `tests/test_weekly_report.py`

**Interfaces:**
- Consumes: `spark_logs._open_capture`, `parse_entry`, `_ip`, `_learn_wan_ip`, `TP_BLADES`; `capture_watcher.QUIET_INBOUND_TYPES`. If the import pulls in too much, copy the one value with a comment naming its source.
- Produces `week(today: date) -> (first: date, last: date)`. `last` is the latest Saturday strictly before `today`, and `first = last - 6 days`.
  - Sunday 2026-12-13 → (2026-12-06, 2026-12-12).
  - Monday 2026-12-14 → the same.
  - Saturday 2026-12-12 → (2026-11-29, 2026-12-05).
- Produces `BLOCK_RE = re.compile(r'Action="(?:drop|reject|prevent|block)"', re.I)` and `XLATESRC_RE = re.compile(r'xlatesrc="([^"]+)"')`. Both are prefilters, so only matching lines are parsed.
- Produces `PORT_NAMES`, a dict `(proto, port) -> label` (proto `"tcp"`/`"udp"`). It holds at least:
  - TCP: 21 FTP, 22 SSH, 23 Telnet, 25 SMTP, 80 Web, 443 Web, 445 SMB, 1433 SQL Server, 2323 Telnet, 3306 MySQL, 3389 RDP, 5555 ADB, 5900 VNC, 6379 Redis, 7547 TR-069, 8080 Web, 34567 Recorders, 37215 Huawei routers, 52869 Realtek routers.
  - UDP: 53 DNS, 123 NTP, 161 SNMP, 1900 UPnP, 5060 SIP.
- Produces `category(entry) -> str`, in this order:
  - A TP row whose `Protection Type` (lower-cased, stripped) is in `QUIET_INBOUND_TYPES` → `"Bad reputation"`.
  - `proto == "1"` → `"Ping"`.
  - A named `(proto, svc)` → `f"{name} {port}"`, e.g. `"Telnet 23"`.
  - Else `f"Port {svc}"`, or `"Other"` when `svc` is not a number.
- Produces `count_blocks(capture_dir, first, last) -> dict` with keys:
  - `attempts` (int);
  - `sources` (Counter src → rows);
  - `categories` (Counter label → rows);
  - `category_sources` (dict label → set of src);
  - `missing` (list of dates with no capture).
- What `count_blocks` counts as a row:
  - `src` is global;
  - `dst` is not private;
  - the action is blocking;
  - `ProductName` is `"VPN-1 & FireWall-1"` or in `TP_BLADES`;
  - `src` is not that day's WAN address, learned with `spark_logs._learn_wan_ip({"xlatesrc": v} for v in the day's XLATESRC_RE matches)`;
  - plain or `.gz` days both count.
- Produces `MIRAI_LABELS = ("Telnet 23", "Telnet 2323", "Recorders 34567")`.
- Produces `SCANNER_ASNS = {209334: "Modat", 213412: "ONYPHE", 398324: "Censys", 398705: "Censys", 398722: "Censys"}`. The first two were seen in the capture.
  - Verify each Censys number with `whois -h whois.cymru.com " -v AS398324"` and keep only numbers whose AS name names Censys.
  - Add a research scanner only when its AS name names it.
- Produces `WHOIS_HOST, WHOIS_PORT, WHOIS_TIMEOUT = "whois.cymru.com", 43, 60`.
- Produces `whois(addresses, connect=socket.create_connection, timeout=WHOIS_TIMEOUT) -> dict[str, tuple[int | None, str, str]]`, mapping address → (asn, cc, as_name).
  - It sends `"begin\nverbose\n" + "\n".join(addresses) + "\nend\n"` and reads to EOF.
  - It parses each `|`-separated line whose first field is digits: AS | IP | prefix | CC | registry | allocated | AS name.
  - Lines it cannot parse are skipped, and an address missing from the answer is absent from the dict.
  - `OSError` (and `socket.timeout`) propagate.
  - It does nothing for an empty list.
- Produces `network_name(as_name) -> str`:
  - It keeps the part after the first `" - "` when present.
  - It drops a trailing `", XX"` (two capital letters).
  - It cuts the result to 40 characters.
  - `"KIXS-AS-KR-KR - Korea Telecom, KR"` → `"Korea Telecom"`.
  - `"AMAZON-02, US"` → `"AMAZON-02"`.

- [ ] **Step 1: Write the failing tests** in the style of the existing modules. Each test writes captures into a temporary `syslog/` from the `detection()` and `INBOUND_DROP` fixtures, with 185.1.2.x sources.
  - `test_week_ends_on_the_saturday_before` (the three cases above).
  - `test_counts_inbound_blocks_from_firewall_reputation_and_threat_prevention`.
  - `test_leaves_out_accepts_lan_destinations_and_lan_sources`.
  - `test_leaves_out_the_days_wan_address_learned_from_its_translations`. The fixture's WAN address is 203.0.113.x, and the test learns it rather than naming it in code.
  - `test_categories_name_known_ports_ping_and_bad_reputation`.
  - `test_reads_a_gzipped_day`.
  - `test_a_missing_day_is_listed_in_missing`.
  - `test_whois_sends_one_bulk_query_and_parses_the_verbose_answer`:
    - The fake `connect` returns an object with `sendall` and `recv`. It records what was sent and answers two lines plus one header and one garbage line.
  - `test_whois_failure_propagates_for_the_caller`.
  - `test_network_name_strips_handle_and_country_and_cuts_long_names`.
- [ ] **Step 2: Run them and confirm they fail.** Run `python3 -m unittest tests.test_weekly_report 2>&1 | tail -3`.
- [ ] **Step 3: Implement the counting and whois half of `weekly_report.py`.** Write a module docstring in the repo's style: what it reads, what it sends, and the D16 reference.
- [ ] **Step 4: Run both unittest runs and confirm all pass.**
- [ ] **Step 5: Commit.** Message: `weekly_report.py: count the week's inbound blocks and resolve their networks`.

---

### Task 8: `weekly_report.py`: the verdict, the feed, the checks, the message and sending it

**Files:**
- Modify: `weekly_report.py`
- Test: `tests/test_weekly_report.py`

**Interfaces:**
- Consumes:
  - Task 7's functions;
  - Task 1's `send_message(text, parse_mode="HTML")`;
  - the `alerts.jsonl` record of Tasks 2 and 5;
  - `spark_brief._git`, `_fields`, `_count`;
  - `spark_brief.LOOKUP_ERROR_RE`;
  - `telegram_api.from_keychain`.
- Produces `alert_counts(path, start: datetime, end: datetime) -> dict[str, list[date]]`. It maps `"through"`, `"blocked"`, `"reported"` → the dates of the records in [start, end).
  - Kind `added` counts as `through`.
  - Lines that are not JSON objects with a parsable `time` are skipped.
  - A missing file gives empty lists.
- Produces `feed_changes(feed_path, start: datetime, end: datetime) -> (added: int, removed: int)`.
  - It diffs the last commit before `start` against the last commit before `end`, both touching the feed (`git rev-list -1 --before=<iso> HEAD -- <name>`). The empty tree stands in when there is no commit before `start`.
  - A row is counted by VALUE. A VALUE on both sides, rewritten in place, is neither added nor removed.
  - Outside a repository it returns (0, 0).
- Produces `RUN_START = "Daily check starting"` and `BRIEF_STEP = ("Brief sent to Telegram", "Nothing got through; no brief sent.", "the brief was not sent", "printing the brief instead")`.
- Produces `checks(log_text, start: datetime, end: datetime) -> dict` with keys `started`, `finished`, `stops` (list of `"lookup quota"` / `"service did not answer"`), `running` (bool) and `failed_lookups` (int).
  - A run is the text from a timestamped `Daily check starting` line to the next.
  - Only runs whose start time falls in [start, end) count.
  - A run is finished when it holds any `BRIEF_STEP` text.
  - Its stop is named when it holds `Lookup quota reached` or `The reputation service did not answer`.
  - The last run, with no `Daily check done` and no `ERROR:` line, is `running`.
  - `failed_lookups` counts the run lines `LOOKUP_ERROR_RE` matches with status `error` or `unreachable`.
- Produces `render(first, last, verdict, counts, info, feed, runs) -> str`, Telegram HTML. `info` is None when whois failed. Every inserted string goes through `html.escape`. Lines in this order, with blank lines between sections:
  1. `<b>Weekly report, <first> to <last></b>`, with dates as `6 to 12 December`, or `29 November to 5 December` across months.
  2. The verdict.
     - No records: `Nothing got through. No device reached a listed address.`
     - Else one line per non-empty kind: `Got through: <n> (<days>)`, `Blocked, check the device: <n> (<days>)` and `Possibly bad, not added: <n> (<days>)`. Days are distinct weekday abbreviations in date order, e.g. `Tue, Thu`.
  3. `Blocked <b><attempts:,></b> attempts from <b><addresses:,></b> addresses.`
  4. `<b>What they tried</b>`, then a `<pre>` table.
     - Its rows are the busiest unnamed `Port N`, `Bad reputation` and up to five other named labels, sorted by count, then `Everything else` with the remainder.
     - Labels are left-aligned and counts right-aligned with commas.
     - After the table, when an unnamed port has a row: `Port <N> came from <k> addresses.`
  5. `<b>Where from</b>`, then a line.
     - It holds the top five countries by attempts as `US 31%` (rounded, 0% left out), joined by `, `, then `. Busiest networks: <A>, <B>, <C>.` from the top three AS by attempts via `network_name`.
     - When `info` is None, this is the single line `Country and network lookup unavailable this week.`
  6. `<b>Who</b>`, then these lines:
     - `Named attacker group: none found.`
     - `Research scanners (<names>): <p>%.`, when any `SCANNER_ASNS` address sent attempts and `info` is not None. Names are distinct, by attempts.
     - `Mirai-type pattern: <n> addresses tried telnet 23/2323 or the recorder port 34567, the way Mirai-type botnets spread.`, when n > 0.
     - `Rest: unattributed.`
  7. `<b>Busiest addresses</b>`, then a `<pre>` table of the top four, as `address  count  CC`. The CC is left out when `info` is None, and is `??` for an address whois did not answer.
  8. `<b>Feed:</b> <added> added, <removed> removed.`, where 0 reads `none`.
  9. `<b>Checks:</b> <finished> of <max(7, started)> daily checks finished`, followed by:
     - `, <k> of them stopped early (<names>)` when there are stops;
     - `, one still running` when running;
     - `.`;
     - then ` <n> single lookup(s) failed.` when n > 0, using `spark_brief._count(n, "single lookup")`.
  10. Only when days are missing: `No capture for <Tue 8 Dec, …>: the receiver was down.`
  - With zero attempts, items 4, 5, 7 and the scanner line are left out, and whois is not called.
- Produces `main(argv=None) -> int` with these arguments:
  - `--send`;
  - `--dir` (default `spark_logs.DEFAULT_DIR`);
  - `--feed` (default `vt_check.FEED`);
  - `--daily-log` (default `~/Library/Logs/spark-ioc-feed/daily-check.log`);
  - `--today` (hidden).
- `main` prints `<timestamp> Weekly report starting` first, then builds the message.
  - `alert_counts` and `feed_changes` use the capture week, `[first 00:00, last + 1 day 00:00)`.
  - `checks` uses `[now - 7 days, now)`, so the check that ran that morning counts.
  - `whois` gets every source; `OSError` → `info = None`.
  - Sending with `--send` and a bot: it sends with `parse_mode="HTML"`, logs `Weekly report sent`, and returns 0.
  - Without `--send`, or without a bot, it prints the message and returns 0.
  - When Telegram refuses, it prints the message and the error, and returns 1.
  - Any other exception while building: under `--send`, it sends the plain notice `Weekly report failed: <ExceptionType>; see weekly-report.log`, best effort. It returns 1, and the traceback goes to stderr.

- [ ] **Step 1: Write the failing tests.**
  - `test_the_verdict_counts_each_kind_with_its_days`: added and through join `Got through`.
  - `test_malformed_alert_lines_are_skipped` (Review Focus 3).
  - `test_feed_changes_counts_rows_by_value_and_ignores_rewrites`: a temporary git repository with three commits.
  - `test_checks_counts_finished_stopped_running_and_failed_lookups`: a log with seven runs, one with a quota stop, the last with no end, and two `error (HTTP 500 )` lines.
  - `test_a_run_cut_short_in_the_log_is_not_finished` (Review Focus 3).
  - `test_render_matches_the_chosen_layout`: a full message with fixed inputs, asserted line by line in the order above.
  - `test_nothing_got_through_reads_as_one_line`.
  - `test_whois_failure_keeps_the_report_with_the_unavailable_line`: no CC column and no scanner line.
  - `test_a_missing_capture_day_is_named_and_the_rest_counted` (Review Focus 2).
  - `test_a_week_with_no_attempts_skips_the_tables_and_whois`.
  - `test_inserted_text_is_escaped_and_the_message_fits` (Review Focus 5):
    - The fake whois returns AS names `"<b>Evil & Co</b>, XX"` and 200 characters.
    - The rendered text holds `&lt;b&gt;Evil &amp; Co`.
    - `len(text) <= telegram_api.MESSAGE_LIMIT`, with full tables and seven-day verdict lines.
  - `test_main_sends_html_once_and_logs_it`: a fake Telegram through `patch.object(telegram_api, "from_keychain")`.
  - `test_main_without_a_bot_prints_the_report`.
  - `test_a_crash_sends_the_plain_failure_notice_and_exits_1`.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run both unittest runs and confirm all pass.** Also do a dry run against the real capture, read-only and printing: `python3 weekly_report.py --today 2026-12-13`.
  - Expected: a message in the chosen layout, under 4096 characters.
  - Do not paste its addresses into the repository, the plan or the commit.
- [ ] **Step 5: Commit.** Message: `weekly_report.py: compose and send the Sunday report of every attempt`.

---

### Task 9: The Sunday LaunchAgent

**Files:**
- Create: `launchd/com.spark-ioc-feed.weekly.plist`
- Test: `tests/test_weekly_report.py` (`PlistTest`)

**Interfaces:**
- `Label`: `com.spark-ioc-feed.weekly`.
- `ProgramArguments`: `[<the Python.app binary path used by the news plist>, "/Volumes/eDisk_2TB/Projects/Personal Security Agent/spark-ioc-feed/weekly_report.py", "--send"]`. Python.app runs the script directly, so no bash is needed.
- `WorkingDirectory`: the repository.
- `StartCalendarInterval`: `{Weekday: 0, Hour: 9, Minute: 30}`.
- Both log paths: `/Users/home-server/Library/Logs/spark-ioc-feed/weekly-report.log`.
- A header comment in the news plist's style covers what it runs (D16), why Python.app, install, run now, log and stop.
  - It also says that a run missed while the Mac was off is made up with `launchctl start com.spark-ioc-feed.weekly`.

- [ ] **Step 1: Write the failing test.** `test_runs_the_report_on_sundays_at_0930_under_python_app_and_logs_under_library`, modelled on `test_runs_the_script_every_morning_at_0730_under_python_app_and_logs_under_library` in `tests/test_daily_check.py`.
- [ ] **Step 2: Run it and confirm it fails.**
- [ ] **Step 3: Write the plist.** Check it with `plutil -lint launchd/com.spark-ioc-feed.weekly.plist`.
- [ ] **Step 4: Run both unittest runs and confirm all pass.**
- [ ] **Step 5: Commit.** Message: `LaunchAgent for the weekly report, Sundays 09:30`.

---

### Task 10: Documents

**Files:**
- Modify: `README.md`:
  - "Mining the gateway's own logs" and "Daily check on this Mac": outbound additions; the brief only when needed.
  - "Telegram: alerts, …": "Alerts" now covers got-through, check-this-device and the one-minute hold; "The morning brief" is when it is sent and its lines.
  - A new "### The weekly report" section covers what it holds, its sources, the HTML exception, and installing and running its LaunchAgent.
- Modify: `CHANGELOG.md`, with an `[Unreleased]` entry under Changed (alerts, brief, outbound additions) and under Added (weekly report, LaunchAgent, `syslog/alerts.jsonl`).
- Modify: `docs/system-design.md`:
  - Section 2, the system overview: the new job, the record file and the alert rule.
  - D6: amend "every run ends with one Telegram message", pointing to D16.
  - D16 (c): if Task 4 deleted `committed_rows`, add one line saying the marker no longer feeds a brief section.
- Modify: `capture_watcher.py` and `spark_brief.py` module docstrings, if Tasks 4–6 left any stale sentence.
- Wiki, not in this repository: draft the How-it-works change in `docs/superpowers/plans/2026-12-08-d16-wiki-how-it-works.md` (the replacement paragraphs only). It is applied to the wiki after the merge (see below).

- [ ] **Step 1: Make the edits.**
  - No real address, device or name may appear; example addresses come from documentation ranges.
  - Check with `git grep -nE 'virustotal|\bVT\b' -- README.md CHANGELOG.md` that no public text names the lookup service. Expected: no new hits.
- [ ] **Step 2: Run both unittest runs and `python3 feed_lint.py spark-ioc-feed.csv`.** Expected: green and clean.
- [ ] **Step 3: Commit.** Message: `Document D16: alerts for what got through, the quiet brief and the weekly report`.

---

## After the build (only on the owner's word)

These steps are not tasks for an implementer:
1. The final whole-branch review.
2. Ask the owner whether to merge. On their word:
   - Fast-forward `main`.
   - Push.
   - `launchctl kickstart -k gui/501/com.spark-ioc-feed.telegram`.
3. Install the weekly agent:
   - `cp launchd/com.spark-ioc-feed.weekly.plist ~/Library/LaunchAgents/`
   - `launchctl bootstrap gui/501 ~/Library/LaunchAgents/com.spark-ioc-feed.weekly.plist`
4. Apply the wiki draft to How-it-works in a scratchpad clone of the wiki, and push it with `-c credential.helper='!/Users/home-server/bin/gh auth git-credential'`.
5. On Sunday the 13th (or by `launchctl start`), check the first report arrived and read `weekly-report.log`.
