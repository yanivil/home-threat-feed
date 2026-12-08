#!/usr/bin/env python3
"""Weekly report of the inbound blocks (D16), counting and network-lookup half.

Reads the week's daily capture files (syslog/spark-YYYY-MM-DD.log, plain or .gz) and counts the
inbound rows the gateway blocked: how many, from which sources, against which ports. Resolves the
sources' networks with Team Cymru's bulk whois (one query, TCP 43). It sends nothing and writes
nothing; the rendering and the Telegram message are added separately.
"""
import re
import socket
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

import capture_watcher
import spark_logs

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
