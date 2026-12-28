# iocsift: pulling indicators out of a messy incident note

`iocsift` is a single Python file that reads text and prints the indicators of
compromise it contains, in a form you can paste into a blocklist. It exists
because the first ten minutes of an incident are usually spent retyping
`198[.]51[.]100[.]77` into something that can be blocked.

Every number and every output block below comes from a run on 2026-12-28 against
the code at commit `8ec6e6b`. The commands are listed at the end so the runs can
be repeated.

## The problem

Indicators arrive defanged. An analyst writes `hxxps://bad-site[.]top/login` so
the link cannot be clicked by accident, and a threat report writes
`evil[at]example[.]com` so a mail client does not turn it into a mailto. That is
the right habit, and it means the same indicator has five common spellings.
Copying them out by hand is slow and a single wrong digit produces a blocklist
entry that protects nothing while looking correct.

The job is narrow on purpose: normalise, extract, de-duplicate, print. No
enrichment, no scoring, no verdict.

## How it works

```
raw text
  -> refang (6 ordered substitutions)
  -> per-type regex pass (URL, e-mail, SHA256, SHA1, MD5, CVE, IPv4, IPv6)
  -> mask URLs and e-mails out of the text
  -> domain pass over what is left
  -> de-duplicate per type, in the order found
  -> table | JSON | CSV, optionally defanged again
```

## Design decisions

**Refang first, once, in a fixed order.** The patterns are ordered so that
`hxxp` becomes `http` before the URL pattern runs, and `[.]` becomes `.` before
the domain pattern runs. Doing it per-match instead would mean every extractor
carries its own copy of the defang rules, and they would drift.

**Validate IPv4 with the standard library, not with the regex.** The regex finds
candidates, then `ipaddress.IPv4Address` decides. `1.2.3.999` is found by the
pattern and dropped by the validator, which is the behaviour a blocklist needs.

**Label non-public addresses instead of dropping them.** `ipaddress.is_global`
is the single source of truth for RFC 1918, loopback, link-local and the RFC
5737 documentation ranges. The default output marks them `(non-public)`;
`--exclude-private` removes them. The alternative, a hand-written list of
private ranges, goes stale and gets the documentation ranges wrong.

**Mask before the domain pass.** A URL like
`http://198.51.100.77/drop/invoice.exe` contains a host and a file name that
both look like domains. The tool removes every URL and e-mail match from the
text first, then scans for bare domains, and drops anything whose last label is
a known file extension. Two unit tests pin this down: the host of a URL is not
reported as a domain, and `invoice.exe` is not reported as a domain.

**Keep the order stable.** Per type, values are kept in first-seen order with a
set for de-duplication, so two runs over the same note produce the same report
and a diff between two notes is readable.

**Standard library only.** This runs on an analyst's laptop or a jump box where
installing packages is a change request. `argparse`, `re`, `ipaddress`, `json`
and `csv` cover the whole tool.

## Measured behaviour

### The sample incident note

```
$ python3 iocsift.py sample_incident.txt
iocsift 1.0.0 - 13 indicator(s)

URL (2)
  https://servix-payments.top/invoice/view?id=88213
  http://198.51.100.77/drop/invoice.exe

DOMAIN (1)
  update-check.servix-payments.top

IPV4 (3)
  198.51.100.77  (non-public)
  203.0.113.9  (non-public)
  192.0.2.55  (non-public)

EMAIL (2)
  billing@servix-payments.top
  accounts@secure-billing.online

MD5 (1)
  5d41402abc4b2a76b9719d911017c592

SHA1 (1)
  2fd4e1c67a2d28fced849ee1bb76e7391b93eb12

SHA256 (1)
  9f2c1b6d4e8a7f0c3b5d1e9a2c4b6d8e0f1a3c5b7d9e1f2a4c6b8d0e2f4a6c8b

CVE (2)
  CVE-2023-50164
  CVE-2021-44228
```

13 indicators: 2 URLs, 1 domain, 3 IPv4, 2 e-mails, 1 hash of each length, 2
CVEs. The note contains the CVE twice in different case (`CVE-2023-50164` and
`cve-2021-44228`), and both are normalised to upper case. The output is
byte-identical to the committed `sample-output.txt`, which CI checks with
`diff`.

`--json` returns the same 13 with `"count": 13`. `--csv` emits 13 rows after the
header. `--defang` rewrites the output as `hxxps://servix-payments[.]top/...`.
`--only domain --only ipv4 --exclude-private` reduces the report to one line:
`update-check.servix-payments.top`, because all three IPv4 addresses in the
sample are in documentation ranges and are therefore not globally routable.

### IPv6: measured, and narrower than the README used to claim

Five lines of input, one address form each:

```
$ python3 iocsift.py /tmp/ipv6probe.txt
iocsift 1.0.0 - 2 indicator(s)

IPV4 (1)
  192.0.2.1  (non-public)

IPV6 (1)
  2001:0db8:85a3:0000:0000:8a2e:0370:7334  (non-public)
```

The full eight-group form was found. `2001:db8::1` and `::1` were not. The
IPv4-mapped form `::ffff:192.0.2.1` was not found as IPv6 either, but its
embedded address came out as an IPv4 indicator. So the honest statement is: the
tool reads full-form IPv6 and does not reconstruct compressed forms. The
previous README said "compressed forms" in the type table; that is corrected in
this release.

### Two smaller measurements

- A 96-character hex run that contains a 32-character MD5 substring returns no
  MD5. The pattern needs a word boundary at both ends. For a run of raw bytes
  that is the right call, but it means a hash pasted with no space around it can
  be missed.
- The same URL in two letter cases is reported twice:
  `HTTP://A.example/x` and `http://a.example/x` both appear. Domains, e-mails
  and hashes are lowercased before de-duplication, so those collapse correctly.

## Where it does less than the name suggests

- "IPv6 support" means the full form only, and IPv6 candidates are not validated
  with `ipaddress` the way IPv4 candidates are.
- The tool never fails a pipeline: an empty result still exits `0`.
- `--only` accepts any of the nine types, including ones that produced nothing,
  which is convenient but makes a typo silent.

## Limits

It reads text with patterns. It does not resolve names, check reputation, or
enrich indicators with whois or GeoIP, and it does not decide whether an
indicator is malicious, only that it looks like one. Unicode homoglyph domains
and indicators split across two lines are not reconstructed. CIDR blocks are not
extracted.

## What I would do differently

1. **Parse IPv6 candidates instead of pattern-matching them.** Take every token
   that contains two or more colons, hand it to `ipaddress.ip_address`, and
   report the normalised form. That adds compressed forms and validation in one
   change, and it needs unit tests: today the suite has no IPv6 case at all,
   which is how the gap survived.
2. **Normalise URLs before de-duplication** (lowercase scheme and host, keep the
   path) so the same URL in two cases counts once.
3. **Add `--fail-on-empty`** so the tool can gate a pipeline on "the note
   contained no indicators", which is a real finding during triage.
4. **Report line numbers in the JSON output**, so a reviewer can jump back to
   the sentence an indicator came from.

## Reproducing this

```bash
git clone https://github.com/Amr-Sherif-11/iocsift.git && cd iocsift
python3 -m unittest discover -p 'test_*.py'        # 10 tests
python3 iocsift.py sample_incident.txt | diff - sample-output.txt
printf 'full 2001:0db8:85a3:0000:0000:8a2e:0370:7334\ncompressed 2001:db8::1\nloopback ::1\nmapped ::ffff:192.0.2.1\n' > /tmp/ipv6probe.txt
python3 iocsift.py /tmp/ipv6probe.txt
```
