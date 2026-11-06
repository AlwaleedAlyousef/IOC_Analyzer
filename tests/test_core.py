import unittest
from unittest.mock import patch
from ioc_analyzer.core import normalize, extract

class NormalizationTests(unittest.TestCase):
    def test_url_case(self):
        self.assertEqual(normalize("https://EXAMPLE.com/Login?Token=AbC")["normalized"],
                         "https://example.com/Login?Token=AbC")
    def test_defang(self):
        self.assertEqual(normalize("hxxps://evil[.]example/a")["host"], "evil.example")
    def test_port(self):
        self.assertIn(":8443", normalize("https://example.com:8443/a")["match_key"])
    def test_fragment(self):
        r = normalize("https://example.com/a#b")
        self.assertTrue(r["normalized"].endswith("#b"))
        self.assertFalse(r["match_key"].endswith("#b"))
    def test_encoded_slash(self):
        self.assertNotEqual(normalize("https://example.com/a%2Fb")["match_key"],
                            normalize("https://example.com/a/b")["match_key"])
    def test_query_order(self):
        self.assertNotEqual(normalize("https://example.com/?a=1&b=2")["match_key"],
                            normalize("https://example.com/?b=2&a=1")["match_key"])
    def test_userinfo(self):
        self.assertEqual(normalize("https://trusted.example@other.test/")["host"], "other.test")
    def test_idn(self):
        self.assertEqual(normalize("bücher.example")["match_key"], "xn--bcher-kva.example")
    def test_ipv6(self):
        self.assertEqual(normalize("2001:0db8::1")["match_key"], "2001:db8::1")
    def test_invalid(self):
        for value in ["999.0.0.1", "192.000.2.1", "https://example.com:99999/",
                      "https:///a", "https://example.com/%GG", "bad domain.example",
                      "https://example.com:/", "https://example.com\\evil/a"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize(value)
    def test_hash(self):
        self.assertEqual(normalize("A" * 64)["match_key"], "a" * 64)
    def test_idempotent(self):
        for value in ["hxxps://EXAMPLE[.]com/A?X=1", "bücher.example", "2001:db8::1"]:
            first = normalize(value)
            self.assertEqual(normalize(first["normalized"])["normalized"], first["normalized"])

class ExtractionTests(unittest.TestCase):
    def test_provenance_and_duplicates(self):
        text = "First login.example\nThen login.example"
        items = extract(text)["occurrences"]
        self.assertEqual(len(items), 2)
        self.assertEqual([i["line"] for i in items], [1, 2])
        for item in items:
            self.assertEqual(text[item["start"]:item["end"]], item["raw"])
    def test_no_nested_url_domain(self):
        self.assertEqual(len(extract("https://example.com/path")["occurrences"]), 1)
    def test_defanged_ipv4(self):
        item = extract("192[.]0[.]2[.]1")["occurrences"][0]
        self.assertEqual(item["normalized"], "192.0.2.1")
        self.assertEqual(item["kind"], "ip")
    def test_bad_ip_issue(self):
        self.assertEqual(len(extract("999.0.0.1")["issues"]), 1)
    def test_punctuation_explicit(self):
        item = extract("https://example.com/a.")["occurrences"][0]
        self.assertTrue(item["normalized"].endswith("."))
        self.assertIn("warning", item)
    def test_no_network(self):
        with patch("socket.socket", side_effect=AssertionError("Network forbidden")):
            self.assertEqual(len(extract("hxxp://a[.]example/x 192.0.2.1")["occurrences"]), 2)

if __name__ == "__main__":
    unittest.main()
