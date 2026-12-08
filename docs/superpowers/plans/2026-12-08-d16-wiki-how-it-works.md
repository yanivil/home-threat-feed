# D16: wiki change for "How it works" (draft)

Apply to the wiki's `How-it-works.md` in a scratchpad clone after the merge. Only the replacement
text is here. Each block says which part of the page it replaces. The wiki is not touched by the
build.

## 1. Replaces the opening line under the title

Old: `One gateway, one always-on Mac on the LAN, one public repository, and four small jobs.`

New:

One gateway, one always-on Mac on the LAN, one public repository, and five small jobs.

## 2. Replaces the Mermaid diagram's `subgraph mac` members and its edges

In `subgraph mac`, after the `B[...]` line, add:

```
            W["weekly_report.py<br/>Sundays 09:30"]
```

Add a node outside the subgraphs, next to `TG`:

```
    CY["Team Cymru<br/>bulk whois"]
```

Replace the edge `D -- "morning brief" --> TG` and add the new ones:

```
    D -- "morning brief, only when needed" --> TG
    R -- "the week's files" --> W
    W -- "countries and networks" --> CY
    W -- "weekly report" --> TG
```

## 3. Replaces the heading `## The four jobs` and the table rows for the daily check and the Telegram bot

Heading: `## The five jobs`

| Job | When | What it does |
|---|---|---|
| **Daily check** | 07:30 | Takes the feed lock, pulls, lints the feed, reads the last two days of logs, runs the candidates through a reputation lookup in a fixed order, appends the confirmed rows, lints again, commits and pushes. An outbound destination that 5 or more engines flag is added to the feed like an inbound source. It then sends the morning brief to Telegram, but only when something got through or the system needs attention; on any other morning it logs that nothing got through and sends nothing. |
| **Telegram bot** | always | Alerts as things happen (capped, with a short note on the attacker) only for what got through the gateway, and for a LAN device's call to a known-bad host that the gateway blocked. A feed hit is held for a minute first, so a connection the gateway then blocked is not reported as having got through. It also answers `/who` and adds indicators sent to it after a reputation lookup, one commit each. Only the owner's chat is served. |
| **Weekly report** | Sundays 09:30 | Counts every inbound attempt the gateway blocked in the seven days from Sunday to Saturday, resolves the sources' countries and networks with Team Cymru's bulk whois, and sends one message: what got through, what was blocked, what they tried, where from, which are known research scanners, and how the checks fared. It names no attacker group, because nothing it reads does. |

## 4. Replaces the first two rows of the "A day in the life" table

| Time | What happens |
|---|---|
| all day | the receiver writes the gateway's logs; the bot watches today's file and alerts, a minute after the event, only on what got through or a LAN device's blocked call to a known-bad host |
| 06:30 (Sundays) | the weekly news check runs, about 15 minutes end to end |
| 07:30 | the daily check runs; a morning brief arrives on Telegram when it is done, only if something got through or the system needs attention |
| 09:30 (Sundays) | the weekly report arrives on Telegram |

(The "every 30 min" and "1st of the month" rows stay.)

## 5. Replaces the bullet "Outbound is reported, not added."

- **Outbound is added only on strong evidence.** A LAN device reaching a flagged host is a
  device to look at, and the brief and the alerts say which device. The host joins the feed
  only when 5 or more engines flag it, so the gateway stops the next call; one flagged by 3 or
  4 is reported as possibly bad and left out.
