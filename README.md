# iocsift

Pull indicators of compromise out of raw text: IP addresses, domains, URLs,
e-mail addresses, file hashes and CVE IDs. It repairs defanged indicators
(`hxxp://evil[.]example`) and can defang its own output again for a safe report.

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
| `ipv6` | compressed forms |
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

## Example run

Real output from the included `sample_incident.txt`, a synthetic phishing note:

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

## Limits

It reads text with patterns. It does not resolve names, check reputation, or
enrich indicators with whois and GeoIP, and it does not decide whether an
indicator is malicious, only that it looks like one. Unicode homoglyph domains
and indicators split across lines are not reconstructed. A hash inside a long
hex string can be missed, which is usually the right behaviour.

## Tests

```bash
python3 -m unittest discover -p 'test_*.py'
```

10 unit tests cover refanging, defanging, each indicator type, the URL and
e-mail masking, and the non-public address filter.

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

**الحدود:** الأداة بتقرا النص بأنماط. مش بتحل أسماء، ولا بتجيب سمعة، ولا بتثري المؤشر بمعلومات whois أو GeoIP، ومش بتقرر إذا كان المؤشر خبيث فعلاً، بس إنه شكله مؤشر. والدومينات اللي فيها حروف مش لاتينية أو المؤشرات المقطوعة على سطرين مش بتتجمع.

**الاستخدام المصرح:** على بيانات مصرح لك بالتعامل معها.

**الترخيص:** MIT.
