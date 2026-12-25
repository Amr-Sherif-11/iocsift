import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import iocsift


class RefangTests(unittest.TestCase):
    def test_defanged_url_is_repaired(self):
        self.assertEqual(iocsift.refang("hxxps://evil[.]example/path"), "https://evil.example/path")

    def test_defang_roundtrip(self):
        self.assertEqual(iocsift.refang(iocsift.defang("http://a.example/x")), "http://a.example/x")

    def test_at_placeholder(self):
        self.assertEqual(iocsift.refang("billing[at]evil[.]example"), "billing@evil.example")


class ExtractTests(unittest.TestCase):
    def test_all_types(self):
        text = ("billing@evil.example hit http://198.51.100.77/drop.exe "
                "md5 5d41402abc4b2a76b9719d911017c592 CVE-2023-50164 "
                "sha1 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12 "
                "sha256 9f2c1b6d4e8a7f0c3b5d1e9a2c4b6d8e0f1a3c5b7d9e1f2a4c6b8d0e2f4a6c8b")
        iocs = iocsift.extract(text)
        self.assertIn("http://198.51.100.77/drop.exe", iocs["url"])
        self.assertIn("billing@evil.example", iocs["email"])
        self.assertIn("5d41402abc4b2a76b9719d911017c592", iocs["md5"])
        self.assertIn("2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", iocs["sha1"])
        self.assertIn("9f2c1b6d4e8a7f0c3b5d1e9a2c4b6d8e0f1a3c5b7d9e1f2a4c6b8d0e2f4a6c8b",
                      iocs["sha256"])
        self.assertIn("CVE-2023-50164", iocs["cve"])

    def test_url_host_is_not_repeated_as_domain(self):
        self.assertNotIn("domain", iocsift.extract("see https://only-host.example/login now"))

    def test_file_name_is_not_a_domain(self):
        self.assertNotIn("domain", iocsift.extract("download http://1.2.3.4/drop/invoice.exe"))

    def test_standalone_domain_is_kept(self):
        self.assertIn("update-check.evil.example",
                      iocsift.extract("beacon to update-check[.]evil[.]example:8443")["domain"])

    def test_private_addresses_can_be_dropped(self):
        self.assertNotIn("ipv4", iocsift.extract("c2 at 10.0.0.5", include_private=False))

    def test_private_address_is_labelled_non_public(self):
        self.assertTrue(iocsift.is_non_public("10.0.0.5"))
        self.assertFalse(iocsift.is_non_public("8.8.8.8"))

    def test_invalid_ipv4_is_rejected(self):
        self.assertNotIn("ipv4", iocsift.extract("version 1.2.3.999 shipped"))


if __name__ == "__main__":
    unittest.main()
