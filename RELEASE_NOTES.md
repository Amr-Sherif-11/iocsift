# Release notes

## v1.0.0 - 2026-12-28

First tagged release. The tool code is the code from commit `8ec6e6b`
("Initial commit: iocsift"), unchanged. What this release adds is the part that
makes the code checkable by someone who did not write it:

- **CI**: `.github/workflows/ci.yml` runs the 10 unit tests on Python 3.8, 3.9,
  3.10, 3.11, 3.12 and 3.13 on every push and pull request, then runs the tool on
  `sample_incident.txt` and diffs the result against `sample-output.txt`.
- **Write-up**: `WRITEUP.md` records the design, the measured behaviour and the
  limits, including the cases where the tool does less than its name suggests.
- **README**: install, usage, one real run with its output, how the extraction
  works, and a Limits section corrected against what the tool actually does.

### What it does

Extracts URLs, domains, IPv4 and IPv6 addresses, e-mail addresses, MD5/SHA1/
SHA256 hashes and CVE IDs from text, after repairing defanged indicators. Prints
a table, JSON or CSV, and can defang its own output.

### Verified in this release

- 10 unit tests pass on Python 3.10.12.
- `python3 iocsift.py sample_incident.txt` returns 13 indicators and matches the
  committed `sample-output.txt` exactly.
- `--json`, `--csv`, `--defang`, `--only` and `--exclude-private` were each run
  on the sample; the outputs are quoted in `WRITEUP.md`.

### Known limits

IPv6 only in the full eight-group form; compressed forms are not reconstructed.
URLs de-duplicate case-sensitively. Hashes inside longer hex runs are not
extracted. Exit code is always 0. No reputation, whois or GeoIP lookup.

### Upgrade notes

First release. Nothing to upgrade from.

### Install

```bash
git clone https://github.com/Amr-Sherif-11/iocsift.git
cd iocsift
python3 iocsift.py --help
```
