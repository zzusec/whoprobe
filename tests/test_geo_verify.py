"""Offline Geofeed / reverse-ranging fixtures; no network access."""
from __future__ import annotations

import email.message
import unittest
import urllib.error
from unittest.mock import patch

import geo_verify as gv
import probe
from tests.test_wire_capture import V4, handler, route

LA, TOKYO, SYDNEY, FRANKFURT = (34.05, -118.24), (35.69, 139.69), (-33.87, 151.21), (50.11, 8.68)


def pts(*items):
    return [{"at": at, "ms": ms} for at, ms in items]


class GeofeedTests(unittest.TestCase):
    FEED = "# c\n8.8.0.0/16,US,,Wide,\n8.8.4.0/24, jp ,JP-13,Tokyo,\n8.8.4.0/22,US,US-CA,Mid,\n8.8.5.0/24,DE,,,\nbad,US\n"

    def match(self, ip="8.8.4.4", start="8.8.0.0", end="8.8.255.255", feed=FEED):
        return gv.match_geofeed(feed, ip, start, end)

    def test_longest_prefix_wins(self):
        self.assertEqual(self.match(), {"prefix": "8.8.4.0/24", "country": "JP", "region": "JP-13", "city": "Tokyo"})
        self.assertEqual(self.match("8.8.7.1")["city"], "Mid")

    def test_entries_outside_referring_block_are_ignored(self):
        self.assertIsNone(self.match("8.8.9.9", "8.8.8.0", "8.8.15.255"))
        self.assertIsNone(self.match("9.9.9.9"))
        self.assertIsNone(self.match("8.8.4.4", "2001::", "2001::1"))

    def test_ipv6_and_withheld(self):
        hit = self.match("2600:3c00::1", "2600:3c00::", "2600:3c0f:ffff:ffff:ffff:ffff:ffff:ffff", "2600:3C00::/32,US,US-TX,Richardson,\n")
        self.assertEqual((hit["country"], hit["city"]), ("US", "Richardson"))
        self.assertIsNone(self.match("8.8.4.4", feed="8.8.4.0/24,,,,\n")["country"])

    def test_reference_from_link_and_remark(self):
        self.assertEqual(gv.geofeed_ref({"links": [{"rel": "geo", "href": "https://a.test/g.csv"}]}), "https://a.test/g.csv")
        self.assertEqual(gv.geofeed_ref({"remarks": [{"description": ["x", "Geofeed: https://b.test/g.csv"]}]}), "https://b.test/g.csv")
        self.assertIsNone(gv.geofeed_ref({"remarks": [{"description": ["Geofeed http://b.test/g.csv", "see geofeed https://c.test"]}]}))

    def test_untrusted_feed_url_must_be_public_https(self):
        def resolve(host, *_a, **_k):
            return [(0, 0, 0, "", ({"ok.test": "8.8.8.8", "in.test": "10.0.0.1", "meta.test": "169.254.169.254"}[host], 443))]
        with patch.object(gv.socket, "getaddrinfo", side_effect=resolve), patch.object(gv.urllib.request, "getproxies", return_value={}):
            self.assertTrue(gv._public_https("https://ok.test/g.csv"))
            for url in ("http://ok.test/", "https://ok.test:8443/", "https://u:p@ok.test/", "https://8.8.8.8/", "https://[::1]/",
                        "https://in.test/", "https://meta.test/", "file:///etc/passwd", "https://"):
                self.assertFalse(gv._public_https(url), url)
            with self.assertRaises(urllib.error.URLError):
                gv._CheckedRedirect().redirect_request(None, None, 302, "", {}, "https://in.test/")


class RangingTests(unittest.TestCase):
    def test_verdicts(self):
        for samples, claim, want in (
            (pts((LA, None)), LA, "no_reply"),
            (pts((LA, 0.6), (SYDNEY, 0.9)), LA, "anycast"),
            (pts((LA, 8), (TOKYO, 110)), LA, "consistent"),
            (pts((LA, 60), (TOKYO, 160)), LA, "inconclusive"),
            (pts((TOKYO, 3), (LA, 105)), LA, "suspect"),
            (pts((TOKYO, 3), ((37.57, 126.98), 32), (LA, 105)), LA, "conflict"),
            (pts((TOKYO, 3)), None, "inconclusive"),
            (pts((FRANKFURT, 300)), LA, "inconclusive"),
        ):
            self.assertEqual(gv.judge_ranging(samples, claim)["verdict"], want, samples)

    def test_quota_pauses_requests(self):
        headers = email.message.Message()
        headers["Retry-After"] = "120"
        err = urllib.error.HTTPError("u", 429, "", headers, None)
        with patch.object(gv, "_ping_cooldown_until", 0.0), patch.object(gv, "_globalping_call", side_effect=err) as call:
            for _ in range(2):
                self.assertEqual(gv._ranging("8.8.4.4", "quota-key", "US", LA), {"verdict": "quota"})
            call.assert_called_once()

    def test_disabled_by_default_sends_nothing(self):
        with patch.dict(gv.os.environ, {}, clear=False), patch.object(gv, "_geofeed", return_value={"status": "none"}), \
                patch.object(gv, "_globalping_call") as call:
            gv.os.environ.pop("WHOPROBE_GLOBALPING", None)
            self.assertEqual(gv.verify("8.8.4.4", {})["ranging"], {"verdict": "disabled"})
            call.assert_not_called()


class EndpointTests(unittest.TestCase):
    def query(self, path, headers=()):
        h = handler(headers, peer=("8.8.8.8", 50121), local=V4[2:])
        body = route(h, path)
        return h._send_json.call_args.kwargs.get("status", 200), body

    def test_other_ips_need_token_and_cross_site_is_refused(self):
        base = "/api/who/geo-verify"
        with patch.object(probe.geo_verify, "verify", return_value={"ok": True}) as verify, \
                patch.object(probe, "lookup_ip_geo", return_value={}), patch.object(probe.rep_extra, "collect", return_value={}), patch.object(probe, "QUERY_TOKEN", "q" * 32):
            for path, headers, want in (
                (base + "?ip=1.1.1.1", (), 401), (base + "?ip=nope", (), 401),
                (base, [("Sec-Fetch-Site", "cross-site")], 403),
            ):
                self.assertEqual(self.query(path, headers)[0], want, path)
            verify.assert_not_called()
            self.assertEqual(self.query(base)[0], 200)
            verify.assert_called_with("8.8.8.8", {})
            self.assertEqual(self.query(base + "?ip=1.1.1.1", [("Authorization", "Bearer " + "q" * 32)])[0], 200)
            verify.assert_called_with("1.1.1.1", {})


if __name__ == "__main__":
    unittest.main()
