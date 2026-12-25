#!/usr/bin/env python3
"""
iocsift - pull indicators of compromise out of raw text.

Incident notes, phishing emails, chat logs and ticket dumps are full of
defanged indicators (hxxp://evil[.]example, 203[.]0[.]113[.]9). iocsift
normalises them, extracts the usual IOC types, and prints them ready to paste
into a blocklist, a SIEM query or a report.

Standard library only.

Author: Amr Sherif
License: MIT
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import OrderedDict

__version__ = "1.0.0"

REFANG = [
    (re.compile(r"hxxps?", re.I), lambda m: "https" if m.group(0).lower().endswith("s") else "http"),
    (re.compile(r"h\*\*ps?", re.I), lambda m: "https" if m.group(0).lower().endswith("s") else "http"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), lambda m: "."),
    (re.compile(r"\[\s*:\s*\]|\(\s*:\s*\)|\[colon\]", re.I), lambda m: ":"),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[at\]|\(at\)", re.I), lambda m: "@"),
    (re.compile(r"\[\s*/\s*\]", re.I), lambda m: "/"),
]

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\)\]\}]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")

TYPE_ORDER = ["url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "cve"]

# Extensions that show up in URL paths; never report them as domains.
FILE_EXT = {"exe", "dll", "sys", "pdf", "zip", "rar", "7z", "gz", "tar", "js", "php",
            "html", "htm", "txt", "doc", "docx", "xls", "xlsx", "png", "jpg", "jpeg",
            "gif", "bat", "ps1", "scr", "apk", "bin", "dat", "csv", "json", "xml", "svg",
            "mp4", "mp3", "iso", "sh", "py", "jar", "msi", "vbs", "hta", "lnk"}


def refang(text):
    for pattern, repl in REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value):
    return (value.replace("http", "hxxp")
                 .replace(".", "[.]")
                 .replace("@", "[at]"))


def valid_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def is_non_public(value):
    """True for RFC1918, loopback, link-local, documentation and other reserved space."""
    try:
        return not ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def extract(text, include_private=True):
    """Return an ordered dict of type -> list of unique values."""
    clean = refang(text)
    found = OrderedDict((t, []) for t in TYPE_ORDER)
    seen = {t: set() for t in TYPE_ORDER}

    def add(kind, value):
        if value not in seen[kind]:
            seen[kind].add(value)
            found[kind].append(value)

    for match in URL_RE.finditer(clean):
        url = match.group(0).rstrip(".,;:")
        add("url", url)
    for match in EMAIL_RE.finditer(clean):
        add("email", match.group(0).lower())
    for match in SHA256_RE.finditer(clean):
        add("sha256", match.group(0).lower())
    for match in SHA1_RE.finditer(clean):
        add("sha1", match.group(0).lower())
    for match in MD5_RE.finditer(clean):
        add("md5", match.group(0).lower())
    for match in CVE_RE.finditer(clean):
        add("cve", match.group(0).upper())
    for match in IPV4_RE.finditer(clean):
        value = match.group(0)
        if valid_ipv4(value) and (include_private or not is_non_public(value)):
            add("ipv4", value)
    for match in IPV6_RE.finditer(clean):
        value = match.group(0)
        if (include_private or not is_non_public(value)):
            add("ipv6", value)

    # Mask URLs and e-mail addresses so their hosts and file names are not
    # reported a second time as bare domains.
    masked = clean
    for match in URL_RE.finditer(clean):
        masked = masked.replace(match.group(0), " ")
    for match in EMAIL_RE.finditer(clean):
        masked = masked.replace(match.group(0), " ")
    for match in DOMAIN_RE.finditer(masked):
        value = match.group(0).lower().rstrip(".")
        if value.rsplit(".", 1)[-1] in FILE_EXT:
            continue
        add("domain", value)

    return OrderedDict((k, v) for k, v in found.items() if v)


def total(iocs):
    return sum(len(v) for v in iocs.values())


def render_table(iocs, do_defang=False):
    out = [f"iocsift {__version__} - {total(iocs)} indicator(s)"]
    for kind in TYPE_ORDER:
        values = iocs.get(kind, [])
        if not values:
            continue
        out.append("")
        out.append(f"{kind.upper()} ({len(values)})")
        for value in values:
            suffix = "  (non-public)" if kind in ("ipv4", "ipv6") and is_non_public(value) else ""
            out.append(f"  {defang(value) if do_defang else value}{suffix}")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="iocsift",
        description="Extract and normalise indicators of compromise from text.",
    )
    parser.add_argument("files", nargs="*", default=["-"],
                        help="text files to read ('-' or none for stdin)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--csv", action="store_true", help="CSV output (type,value)")
    parser.add_argument("--defang", action="store_true", help="print indicators defanged")
    parser.add_argument("--exclude-private", action="store_true",
                        help="drop addresses that are not globally routable (RFC1918, loopback, documentation ranges)")
    parser.add_argument("--only", action="append", choices=TYPE_ORDER,
                        help="restrict output to these types (repeatable)")
    parser.add_argument("--version", action="version", version=f"iocsift {__version__}")
    args = parser.parse_args(argv)

    chunks = []
    for path in args.files:
        if path == "-":
            chunks.append(sys.stdin.read())
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                chunks.append(fh.read())
        except OSError as exc:
            print(f"iocsift: cannot read {path}: {exc}", file=sys.stderr)

    iocs = extract("\n".join(chunks), include_private=not args.exclude_private)
    if args.only:
        iocs = OrderedDict((k, v) for k, v in iocs.items() if k in args.only)

    if args.json:
        print(json.dumps({"tool": "iocsift", "version": __version__,
                          "count": total(iocs),
                          "indicators": iocs}, indent=2, ensure_ascii=False))
    elif args.csv:
        writer = csv.writer(sys.stdout)
        writer.writerow(["type", "value"])
        for kind in TYPE_ORDER:
            for value in iocs.get(kind, []):
                writer.writerow([kind, defang(value) if args.defang else value])
    else:
        print(render_table(iocs, args.defang))
    return 0


if __name__ == "__main__":
    sys.exit(main())
