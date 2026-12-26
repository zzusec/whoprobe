import argparse
import gzip
import http.client
import json
import re
import tempfile
import threading
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

import probe
import visibility


class VisibilityFieldsTest(unittest.TestCase):
    def test_only_allowlisted_values_and_origin_only_referrer(self):
        headers = Message()
        headers.add_header("Cookie", "private-cookie")
        headers.add_header("Authorization", "private-authorization")
        headers.add_header("If-None-Match", "private-etag")
        headers.add_header("X-Custom-Header", "private-custom")
        headers.add_header("User-Agent", "sample-browser")
        headers.add_header("Referer", "https://from.example:8443/private-path?private=code")
        result = visibility.request_record(headers, method="GET", path="/", query="private=code&empty=", scheme="https")
        self.assertTrue(result["cookiePresent"])
        self.assertTrue(result["authHeadersPresent"])
        self.assertEqual(result["queryFieldCount"], 2)
        shown = {x["name"]: x["value"] for x in result["headers"]}
        self.assertEqual(shown["Referer"], "https://from.example:8443")
        self.assertEqual(shown["User-Agent"], "sample-browser")
        for name in ("Cookie", "Authorization", "If-None-Match", "X-Custom-Header"):
            self.assertIsNone(shown[name])
        self.assertNotIn("private-", str(result))

    def test_endpoint_configuration_and_exact_cors(self):
        parser = argparse.ArgumentParser()
        visibility.add_arguments(parser)
        args = parser.parse_args(["--visibility-origin", "https://main.example",
                                  "--visibility-ipv6-url", "https://ipv6.example/who/api/who/visibility/sample"])
        cfg = visibility.Settings.from_args(args)
        self.assertEqual(cfg.routes["ipv6"], "https://ipv6.example/who/api/who/visibility/sample")
        self.assertEqual(cfg.cors("https://main.example")["Access-Control-Allow-Origin"], "https://main.example")
        self.assertFalse(cfg.cors("https://shadow.main.example"))
        with self.assertRaises(ValueError):
            visibility.Settings.from_args(parser.parse_args(["--visibility-h3-url", "https://user@wrong.example/api/who/visibility/sample"]))
        with self.assertRaises(ValueError):
            visibility.Settings.from_args(parser.parse_args(["--visibility-ipv4-url", "http://unencrypted.example/api/who/visibility/sample"]))


class VisibilityHttpTest(unittest.TestCase):
    def setUp(self):
        self.server = probe.ThreadingHTTPServer(("127.0.0.1", 0), probe.WhoProbeHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.settings = visibility.Settings(origins=frozenset({"https://main.example"}))
        self.view = visibility.View(self.settings)
        self.patch = patch.object(probe, "VISIBILITY_VIEW", self.view)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def test_public_assets_revalidate_without_caching_navigation(self):
        with tempfile.TemporaryDirectory() as root, patch.object(probe, "STATIC_DIR", Path(root)):
            asset = Path(root) / "sample.js"
            url = "/who/assets/sample.js?v=1"
            raw = b"/* public fixture */" * 100
            asset.write_bytes(raw)
            compressed = {"Accept-Encoding": "br, gzip"}
            status, zipped, data = self.request("GET", url, compressed)
            self.assertEqual(status, 200)
            self.assertEqual(zipped["Content-Encoding"], "gzip")
            self.assertEqual(gzip.decompress(data), raw)
            self.assertEqual(zipped["Vary"], "Accept-Encoding")
            tag = zipped["ETag"]
            self.assertTrue(tag.startswith('W/"'))
            status, plain, data = self.request("GET", url, {"Accept-Encoding": "*;q=1, gzip;q=0"})
            self.assertEqual((status, data), (200, raw))
            self.assertNotIn("Content-Encoding", plain)
            self.assertEqual(plain["Vary"], "Accept-Encoding")
            self.assertEqual(plain["ETag"], tag)
            status, headers, body = self.request("HEAD", url, compressed)
            self.assertEqual((status, body), (200, b""))
            self.assertEqual(headers["Content-Length"], zipped["Content-Length"])
            for method in ("GET", "HEAD"):
                status, hdr, body = self.request(method, url, {"If-None-Match": '"old", ' + tag[2:]})
                self.assertEqual((status, body), (304, b""))
                self.assertEqual(hdr["ETag"], tag)
                self.assertEqual(hdr["Vary"], "Accept-Encoding")
            asset.write_bytes(raw + b"changed")
            status, hdr, body = self.request("GET", url, {"If-None-Match": tag})
            self.assertEqual((status, body), (200, raw + b"changed"))
            self.assertNotEqual(hdr["ETag"], tag)
            (Path(root) / "movie.webm").write_bytes(raw)
            _, hdr, body = self.request("GET", "/assets/movie.webm", compressed)
            self.assertNotIn("Content-Encoding", hdr)
            self.assertEqual(body, raw)
            large = Path(root) / "large.js"
            large.write_bytes(b"x" * (2 * 1024 * 1024 + 1))
            status, hdr, body = self.request("GET", "/assets/large.js", {})
            self.assertEqual(status, 200)
            self.assertEqual(hdr["Vary"], "Accept-Encoding")
            self.assertEqual(body, b"x" * (2 * 1024 * 1024 + 1))
        status, hdr, body = self.request("GET", "/", {"If-None-Match": "*"})
        self.assertEqual(status, 200)
        self.assertIn("no-store", hdr["Cache-Control"])
        self.assertNotIn("ETag", hdr)
        self.assertEqual(self.embedded(body)["kind"], "navigation")

    def test_cache_demo_never_allocates_or_reflects_visitor_ids(self):
        url = "/api/who/etag"
        _, headers, raw = self.request("GET", url)
        etag = headers["ETag"]
        self.assertFalse(json.loads(raw)["seenBefore"])
        for value, expected in [('"deadbeef12345678"', False), (etag, True), ("W/" + etag, True)]:
            _, hdr, data = self.request("GET", url, {"If-None-Match": value})
            self.assertEqual(hdr["ETag"], etag)
            self.assertEqual(json.loads(data)["etagId"], json.loads(raw)["etagId"])
            self.assertEqual(json.loads(data)["seenBefore"], expected)
            self.assertNotIn(b"deadbeef", data)

    @staticmethod
    def embedded(data):
        match = re.search(rb'<script type="application/json" id="whoNavigationReceipt">(.*?)</script>', data)
        if not match:
            raise AssertionError("missing navigation receipt")
        return json.loads(match.group(1))

    def test_actual_navigation_is_embedded_private_and_html_safe(self):
        unusual = "browser </script><svg onload=bad>"
        for path in ("/", "/who/"):
            status, headers, data = self.request("GET", path + "?k=private-query-value", {
                "Cookie": "receipt_probe=private-cookie-value", "Authorization": "Basic private-auth-value",
                "User-Agent": unusual,
            })
            self.assertEqual(status, 200)
            self.assertIn("no-store", headers["Cache-Control"])
            doc = self.embedded(data)
            self.assertEqual(doc["kind"], "navigation")
            self.assertEqual(doc["request"]["path"], path)
            self.assertTrue(doc["request"]["cookiePresent"])
            self.assertTrue(doc["request"]["authHeadersPresent"])
            self.assertEqual(doc["request"]["queryFieldCount"], 1)
            self.assertIn({"name": "User-Agent", "value": unusual}, doc["request"]["headers"])
            self.assertNotIn(b"<svg onload=bad>", data)
            self.assertNotIn(b"private-", data)

    def test_sample_only_returns_challenge_and_observed_network(self):
        challenge = "ab" * 16
        path = "/who/api/who/visibility/sample?challenge=" + challenge
        headers_in = {
            "Origin": "https://main.example", "Cookie": "secret-cookie-value",
            "X-Real-IP": "2001:db8::10", "X-Edge-Peer-IP": "2001:db8::10",
            "X-Edge-Peer-Port": "35642", "X-Edge-Local-IP": "2001:db8::91", "X-Edge-Local-Port": "443",
            "X-HTTP-Version": "HTTP/3.0", "X-TLS-ALPN": "h3", "X-Forwarded-Proto": "https",
        }
        status, headers, data = self.request("GET", path, headers_in)
        payload = json.loads(data)
        self.assertEqual(status, 200)
        self.assertEqual(payload["challenge"], challenge)
        self.assertEqual(payload["peer"]["ip"], "2001:db8::10")
        self.assertEqual(payload["connection"], {"httpVersion": "HTTP/3.0", "alpn": "h3", "source": "trusted-edge"})
        self.assertEqual(headers["Access-Control-Allow-Origin"], "https://main.example")
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertNotIn(b"secret-cookie-value", data)
        self.assertNotIn("request", payload)
        headers_in["Origin"] = "https://wrong.example"
        self.assertNotIn("Access-Control-Allow-Origin", self.request("GET", path, headers_in)[1])
        self.assertEqual(self.request("GET", "/api/who/visibility/sample")[0], 400)

        # A UDP request can have the same addresses and ports as a TCP one.
        cache = probe.TTLCache(maxsize=4, ttl_sec=30)
        cache.set(("2001:db8::10", 35642, "2001:db8::91", 443), {"tcp": {"ja4t": "tcp-fixture"}})
        with patch.object(probe, "PACKET_CACHE", cache):
            receipt_path = "/api/who/visibility/request"
            h3 = json.loads(self.request("GET", receipt_path, headers_in)[2])
            self.assertIsNone(h3["wire"]["tcp"])
            h2 = json.loads(self.request("GET", receipt_path, {
                **headers_in, "X-HTTP-Version": "HTTP/2.0", "X-TLS-ALPN": "h2",
            })[2])
            self.assertEqual(h2["wire"]["tcp"]["ja4t"], "tcp-fixture")

    def test_shared_page_does_not_embed_visitor_receipt(self):
        shared = {"id": "example1", "createdAt": 123456789, "report": {"score": 88}}
        with patch.object(probe, "get_share_store") as store:
            store.return_value.get.return_value = shared
            status, _, body = self.request("GET", "/who/r/example1", {"User-Agent": "private-example-agent"})
        self.assertEqual(status, 200)
        self.assertIn(b"__WHOPROBE_SHARED__", body)
        self.assertNotIn(b"whoNavigationReceipt", body)
        self.assertNotIn(b"private-example-agent", body)

    def test_cdn_protocol_belongs_to_the_origin_hop_not_the_browser(self):
        ingress = {
            "X-Edge-Peer-IP": "104.16.2.3", "X-Edge-Peer-Port": "44301",
            "X-Edge-Local-IP": "192.0.2.1", "X-Edge-Local-Port": "443",
            "X-HTTP-Version": "HTTP/2.0", "X-TLS-ALPN": "h2", "X-Real-IP": "104.16.2.3",
        }
        sample_path = "/api/who/visibility/sample?challenge=" + "ab" * 16
        cache = probe.TTLCache(maxsize=4, ttl_sec=30)
        cache.set(("104.16.2.3", 44301, "192.0.2.1", 443), {"tcp": {"ja4t": "cdn-tcp"}})
        with patch.object(probe, "PACKET_CACHE", cache):
            for forwarded in ({"CF-Connecting-IP": "9.9.9.9"}, {}, {"CF-Connecting-IP": "invalid"}):
                headers = {**ingress, **forwarded}
                expected_ip = "9.9.9.9" if forwarded.get("CF-Connecting-IP") == "9.9.9.9" else None
                with self.subTest(forwarded=forwarded):
                    receipt = self.embedded(self.request("GET", "/who/", headers)[2])
                    self.assertEqual(receipt["connection"]["source"], "origin-leg")
                    self.assertEqual(receipt["connection"]["httpVersion"], "HTTP/2.0")
                    self.assertEqual(receipt["edgePeer"]["ip"], "104.16.2.3")
                    self.assertIsNone(receipt["wire"]["tcp"])
                    self.assertEqual(receipt["peer"]["ip"], expected_ip)
                    sample = json.loads(self.request("GET", sample_path, headers)[2])
                    self.assertEqual(sample["connection"]["source"], "origin-leg")
                    self.assertEqual(sample["peer"]["ip"], expected_ip)

    def test_dns_handles_stay_in_same_origin_json(self):
        class Dns:
            def issue(self):
                return {"token": "my-private-handle", "host": "one.measure.example", "expiresIn": 60}

            def lookup(self, token):
                return {"observations": [{"resolverIp": "192.0.2.9", "qtype": "A", "ecsNetwork": None}]} if token == "my-private-handle" else None

        start = "/api/who/visibility/dns/start"
        result = "/api/who/visibility/dns/result"
        headers = {"Content-Type": "application/json"}
        self.assertEqual(self.request("POST", start, headers, "{}")[0], 404)
        self.view.dns = Dns()
        self.assertEqual(self.request("POST", start, {**headers, "Sec-Fetch-Site": "cross-site"}, "{}")[0], 400)
        status, _, payload = self.request("POST", start, headers, "{}")
        self.assertEqual(status, 200)
        token = json.loads(payload)["token"]
        self.assertEqual(self.request("GET", result + "?token=" + token)[0], 404)
        self.assertEqual(self.request("POST", result, headers, '{"token":"unknown"}')[0], 404)
        status, _, payload = self.request("POST", result, headers, json.dumps({"token": token}))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["observations"][0]["resolverIp"], "192.0.2.9")
        self.assertNotIn(token.encode(), payload)

    def test_bgp_only_queries_when_requested(self):
        with patch.object(visibility.egress_intel, "fetch_route_history", return_value={"ok": True, "status": "observed"}) as lookup:
            self.request("GET", "/")
            self.request("HEAD", "/api/who/visibility/bgp?prefix=8.8.8.0%2F24")
            lookup.assert_not_called()
            self.assertEqual(self.request("GET", "/api/who/visibility/bgp?prefix=8.8.8.0%2F24")[0], 200)
            lookup.assert_called_once_with("8.8.8.0/24")

    def test_device_permissions_and_notice(self):
        for mount in ("", "/who"):
            _, headers, page = self.request("GET", mount + "/")
            self.assertIn("camera=()", headers["Permissions-Policy"])
            self.assertIn("wp_prepare;dur=", headers["Server-Timing"])
            self.assertIn("未开启访问记录", page.decode())
            with patch.object(probe, "ADMIN_STORE", object()):
                _, _, page = self.request("GET", mount + "/")
                self.assertIn("已开启访问记录", page.decode())
            _, headers, lab = self.request("GET", mount + "/device-check")
            self.assertIn("camera=(self)", headers["Permissions-Policy"])
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertNotIn(b"app.js", lab)

    def test_sample_boundaries(self):
        path = "/who/api/who/visibility/transfer"
        opts = {"X-Who-Sample": "1", "Accept-Encoding": "gzip"}
        self.assertEqual(self.request("GET", path)[0], 403)
        self.assertEqual(self.request("GET", path, dict(opts, **{"Sec-Fetch-Site": "cross-site"}))[0], 403)
        status, headers, data = self.request("GET", path, opts)
        self.assertEqual(status, 200)
        self.assertEqual(len(data), visibility.TRANSFER_SIZE)
        self.assertNotIn("Content-Encoding", headers)
        opts["Content-Type"] = "application/octet-stream"
        self.assertEqual(self.request("POST", path, opts, b"x")[0], 400)
        self.assertTrue(json.loads(self.request("POST", path, opts, data)[2])["ok"])
        _, headers, _ = self.request("GET", "/who/size-check")
        self.assertIn("Sec-CH-Viewport-Width", headers["Accept-CH"])
        _, headers, sample = self.request("GET", "/who/size-result", {"Sec-CH-DPR": "2.5",
                                                                       "Sec-CH-Viewport-Width": "private"})
        self.assertIn(b"<dd>2.5</dd>", sample)
        self.assertNotIn(b"private", sample)
        self.assertEqual(headers["Accept-CH"], visibility.ACCEPT_CH)

    def test_html_responses_disable_local_network_permission_prompts(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 200)
        policy = headers.get("Permissions-Policy", "")
        self.assertIn("local-network-access=()", policy)
        self.assertIn("local-network=()", policy)
        self.assertIn("loopback-network=()", policy)


if __name__ == "__main__":
    unittest.main()
