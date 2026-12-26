"""Offline fixtures for the supplementary reputation sources and JA4H."""
from __future__ import annotations

import hashlib
import ipaddress
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import rep_extra as rx
import whoprobe_admin_store as admin_store


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]


class ExtraTests(unittest.TestCase):
    def test_spamhaus_matches_prefix_and_asn(self):
        drop = [(ipaddress.ip_network("1.10.16.0/20"), "SBL1")]
        self.assertEqual(rx.intel.match_spamhaus("1.10.16.5", 64500, drop, [64500]),
                         {"listed": True, "prefix": "1.10.16.0/20", "sbl": "SBL1", "asn": 64500, "asnListed": True})
        clean = rx.intel.match_spamhaus("8.8.8.8", 15169, drop, [64500])
        self.assertEqual((clean["listed"], clean["asnListed"]), (False, False))
        unknown = rx.intel.match_spamhaus("8.8.8.8", 15169, None, None)
        self.assertEqual((unknown["listed"], unknown["asnListed"]), (None, None))

    def test_empty_download_is_an_error_not_a_clean_result(self):
        with patch.object(rx.intel, "_http_text", return_value='{"type":"metadata"}\n'), patch.object(rx.intel, "SPAMHAUS_CACHE", rx.intel.SimpleTTLCache()):
            with self.assertRaises(ValueError):
                rx.intel.load_spamhaus_drop("drop_v4")

    def test_fcrdns(self):
        for forward, want in ((["8.8.4.4", "8.8.8.8"], True), (["1.1.1.1"], False)):
            with patch.object(rx, "_dns", side_effect=lambda name, kind: ["dns.test."] if kind == "PTR" else forward):
                self.assertEqual(rx._fcrdns("8.8.8.8"), {"status": "ok", "ptr": "dns.test", "confirmed": want})

    def test_keyed_sources_need_a_key_and_failures_are_not_clean(self):
        ok = {"status": "ok"}
        with patch.object(rx, "_CACHE", rx.intel.SimpleTTLCache()), patch.object(rx, "_isc", return_value=ok), \
                patch.object(rx, "_fcrdns", return_value=ok), patch.object(rx, "_spamhaus", side_effect=OSError), \
                patch.object(rx.intel, "_http_json") as http, patch.dict(rx.os.environ, {e: "" for _, e, _ in rx.KEYED}):
            out = rx.collect("8.8.8.8", 15169)
            self.assertEqual((out["keyed"], out["spamhaus"]), ([], {"status": "error"}))
            http.assert_not_called()
            rx.os.environ["WHOPROBE_GREYNOISE_KEY"] = "k"
            for code, want in ((429, "quota"), (500, "error"), (404, "unseen")):
                http.side_effect = urllib.error.HTTPError("u", code, "", None, None)
                self.assertEqual(rx.collect("8.8.8.8", 15169)["keyed"][0]["status"], want)

    def test_ja4h(self):
        headers = [("host", "x"), ("user-agent", "u"), ("cookie", "b=2; a=1"), ("accept-language", "en-US,en;q=0.9"), ("referer", "r")]
        self.assertEqual(rx.ja4h("GET", "HTTP/2.0", headers), f"ge20cr02enus_{sha('user-agent,accept-language')}_{sha('a,b')}")
        self.assertEqual(rx.ja4h("POST", "HTTP/1.1", [("Host", "x")]), f"po11nn010000_{sha('Host')}_{'0' * 12}")
        self.assertIsNone(rx.ja4h("GET", "", headers))

    def test_device_diversity_counts_kinds_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = admin_store.AdminStore(tmp)
            chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36"
            firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
            for ua in (chrome % 140, chrome % 141, firefox, "curl/8.0"):
                store.record_visit(ip="8.8.8.8", event="scan", ua=ua, dedup_sec=0)
            store.record_visit(ip="1.1.1.1", event="scan", ua=firefox, dedup_sec=0)
            self.assertEqual(store.device_diversity("8.8.8.8"), {"days": 7, "kinds": 2})
            store._conn.close()


if __name__ == "__main__":
    unittest.main()
