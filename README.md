# iocsift

[![CI](https://github.com/Amr-Sherif-11/iocsift/actions/workflows/ci.yml/badge.svg)](https://github.com/Amr-Sherif-11/iocsift/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Amr-Sherif-11/iocsift)](https://github.com/Amr-Sherif-11/iocsift/releases)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)

Pull indicators of compromise out of raw text: IP addresses, domains, URLs,
e-mail addresses, file hashes and CVE IDs. It repairs defanged indicators
(`hxxp://evil[.]example`) and can defang its own output again for a safe report.
One file, Python standard library only.

Design notes, measured results and known limits: [WRITEUP.md](WRITEUP.md).

## The problem

An incident note, a phishing e-mail or a chat log arrives full of indicators
that are written so they cannot be clicked: `198[.]51[.]100[.]77`,
`hxxps://bad-site[.]top/login`, `evil[at]example[.]com`. Turning that into a
blocklist means retyping each one by hand, which is slow and easy to get wrong,
and a single wrong digit makes the blocklist useless.

`iocsift` normalises the text, extracts each indicator once, and prints it ready
to paste into a firewall rule, a SIEM query, a DNS blocklist or a report.

## What it extracts

| Type | Notes |
| --- | --- |
| `url` | `http` and `https`, including the path and query |
| `domain` | bare domains, not repeated when they are already inside a URL or an e-mail |
| `ipv4` | validated octet by octet, so `1.2.3.999` is rejected |
| `ipv6` | the full eight-group form only, for example `2001:0db8:...:7334`; compressed forms such as `2001:db8::1` are not reconstructed (see Limits) |
| `email` | lowercased |
| `md5`, `sha1`, `sha256` | 32, 40 and 64 hex characters |
| `cve` | `CVE-2023-50164`, normalised to upper case |

Defanging styles understood on input: `[.]`, `(.)`, `{dot}`, `[dot]`, `[:]`,
`[at]`, `(at)`, `hxxp`, `hxxps`, `h**p`. File names inside URLs (`invoice.exe`)
are not reported as domains.

## Install

Python 3.8 or newer, standard library only:

```bash
git clone https://github.com/Amr-Sherif-11/iocsift.git
cd iocsift
python3 iocsift.py --help
```

There is nothing to install and nothing to configure. Copy `iocsift.py` onto
the machine that holds the incident notes and run it there.

## Usage

```bash
# a saved incident note
python3 iocsift.py incident.txt

# from stdin, JSON for a pipeline
cat mail.txt | python3 iocsift.py --json

# CSV for a spreadsheet or a blocklist import
python3 iocsift.py incident.txt --csv > iocs.csv

# print the indicators defanged again, so the report is safe to share
python3 iocsift.py incident.txt --defang

# only what you care about, and without internal addresses
python3 iocsift.py incident.txt --only domain --only ipv4 --exclude-private
```

| Option | Meaning |
| --- | --- |
| `--json` | JSON with one list per indicator type |
| `--csv` | `type,value` rows |
| `--defang` | defang the output |
| `--exclude-private` | drop addresses that are not globally routable |
| `--only TYPE` | keep only these types (repeatable) |

Exit code is `0` whether or not anything was found; the count is in the output.

## Example run

Real output of `python3 iocsift.py sample_incident.txt` on 2026-12-28, against
the included synthetic phishing note. It is byte for byte the committed
`sample-output.txt`, and CI diffs the two on every push:

```text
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

The `(non-public)` tag is there because the sample uses documentation address
ranges (RFC 5737) instead of real hosts; the tool marks anything that is not
globally routable so you do not paste a lab address into a production blocklist
by accident.

## How it works

1. Refang the whole text: six ordered substitutions turn `hxxp` into `http`,
   `[.]` into `.`, `[at]` into `@` and so on.
2. Run one regex per indicator type over the cleaned text. IPv4 candidates are
   re-checked with `ipaddress.IPv4Address`, so an address with an octet above
   255 is dropped instead of reported.
3. Mask every URL and e-mail match out of the text, then scan for bare domains,
   so a host inside a URL is not reported twice. File extensions such as `.exe`
   are filtered out of the domain pass.
4. De-duplicate per type in the order found, then print a table, JSON or CSV.

## Limits

It reads text with patterns. It does not resolve names, check reputation, or
enrich indicators with whois and GeoIP, and it does not decide whether an
indicator is malicious, only that it looks like one.

Measured limits, all checked by running the tool:

- **IPv6**: only the full eight-group form is recognised. `2001:db8::1`, `::1`
  and `::ffff:192.0.2.1` are not reported (the embedded IPv4 of the last one is
  reported as an IPv4 indicator). IPv6 candidates are also not validated the
  way IPv4 candidates are.
- **URL case**: URLs are de-duplicated exactly, so `HTTP://A.example/x` and
  `http://a.example/x` appear as two indicators. Domains, e-mails and hashes are
  lowercased first and do de-duplicate.
- **Long hex strings**: a hash inside a longer hex run is not extracted, because
  the pattern needs a word boundary on both sides. That is usually the right
  behaviour for a run of hex bytes, and it means a hash pasted without spacing
  can be missed.
- Unicode homoglyph domains and indicators split across two lines are not
  reconstructed. CIDR blocks are not extracted. The tool exits `0` on an empty
  result, so a pipeline has to read the count rather than the exit code.

## Tests

```bash
python3 -m unittest discover -p 'test_*.py'
```

10 unit tests cover refanging, defanging, each indicator type, the URL and
e-mail masking, and the non-public address filter. The suite is offline and
takes under a second. GitHub Actions runs it on Python 3.8 through 3.13 on
every push and pull request, then diffs the sample run against
`sample-output.txt`.

## Authorized use

For incident notes and data you are allowed to handle.

## License

MIT, see `LICENSE`.

---

## بالعربي

**المشكلة:** بلاغ حادثة أو إيميل تصيّد أو محادثة بيوصلوا مليانين مؤشرات مكتوبة بشكل يمنع الضغط عليها: `198[.]51[.]100[.]77`، `hxxps://bad-site[.]top/login`، `evil[at]example[.]com`. تحويل ده لقائمة حجب معناه إعادة كتابة كل مؤشر بإيدك، وده بطيء وسهل الغلط، ورقم واحد غلط بيخلي القائمة كلها بلا فايدة.

الأداة بتنضف النص، وتستخرج كل مؤشر مرة واحدة، وتطبعه جاهز للصق في قاعدة جدار حماية أو استعلام SIEM أو قائمة حجب أو تقرير.

**بتستخرج إيه:** روابط، ودومينات، وعناوين IPv4 و IPv6، وإيميلات، وبصمات MD5 و SHA1 و SHA256، وأرقام CVE. وبتفهم أشكال التعطيل الشائعة زي `[.]` و `(dot)` و `[at]` و `hxxp`، وبترجع المؤشر لشكله الطبيعي.

**التشغيل:**

```bash
python3 iocsift.py incident.txt
cat mail.txt | python3 iocsift.py --json
python3 iocsift.py incident.txt --csv > iocs.csv
python3 iocsift.py incident.txt --defang
python3 iocsift.py incident.txt --only domain --only ipv4 --exclude-private
```

**الحدود:** الأداة بتقرا النص بأنماط. مش بتحل أسماء، ولا بتجيب سمعة، ولا بتثري المؤشر بمعلومات whois أو GeoIP، ومش بتقرر إذا كان المؤشر خبيث فعلاً، بس إنه شكله مؤشر.

والمحدودية المقاسة: الـ IPv6 بتتعرف عليه بالشكل الكامل بس (تمن مجموعات)، فالصيغ المختصرة زي `2001:db8::1` أو `::1` مش بتتطلع. والروابط بتتكرر لو اختلفت حالة الحروف (`HTTP://` مقابل `http://`)، لأن الدومينات والإيميلات والبصمات بس هي اللي بتتحول لحروف صغيرة قبل الحذف المكرر. والهاش جوه سلسلة hex أطول مش بيتطلع. والدومينات اللي فيها حروف مش لاتينية أو المؤشرات المقطوعة على سطرين مش بتتجمع. والأداة بترجع بكود 0 حتى لو ملقيتش حاجة.

**الاختبارات:** 10 اختبارات وحدة، وبتشتغل من غير إنترنت في أقل من ثانية، وGitHub Actions بيشغلها على بايثون 3.8 لحد 3.13 مع كل push.

**الاستخدام المصرح:** على بيانات مصرح لك بالتعامل معها.

**الترخيص:** MIT.
