"""对照公开规范与参考实现的指纹向量，全部离线。"""
import struct
import unittest

import probe


def hello(*, alpn=None, sni=None, sigs=(0x0403,)):
    exts = b"".join(struct.pack("!HH", t, len(d)) + d for t, d in filter(None, (
        (0, sni) if sni is not None else None,
        (13, struct.pack("!H", 2 * len(sigs)) + b"".join(struct.pack("!H", s) for s in sigs)),
        (16, struct.pack("!H", len(alpn) + 1) + bytes([len(alpn)]) + alpn) if alpn is not None else None,
    )))
    body = b"\x03\x03" + b"\1" * 32 + b"\0" + b"\0\2\x13\1" + b"\1\0" + struct.pack("!H", len(exts)) + exts
    hs = b"\1" + struct.pack("!I", len(body))[1:] + body
    return probe.parse_tls_client_hello(b"\x16\3\1" + struct.pack("!H", len(hs)) + hs)


class Ja4Tests(unittest.TestCase):
    def test_alpn_code_examples_from_spec(self):
        for raw, code in ((b"h2", "h2"), (b"http/1.1", "h1"), (b"h", "hh"), (b"", "00"), (b"\xab", "ab"), (b"\x20", "20"),
                          (b"\xab\xcd", "ad"), (b"\x20\x61", "21"), (b"\x30\xab", "3b"), (b"\x61\x20", "60"),
                          (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01")):
            self.assertEqual(probe._ja4_alpn(raw), code, raw)
            self.assertEqual(hello(alpn=raw)["ja4"][8:10], code, raw)

    def test_sni_is_extension_presence_and_signature_grease_is_ignored(self):
        self.assertEqual(hello()["ja4"][3], "i")
        self.assertEqual(hello(sni=b"")["ja4"][3], "d")
        self.assertEqual(hello(sigs=(0x0A0A, 0x0403))["ja4"], hello()["ja4"])


class Ja4tTests(unittest.TestCase):
    def test_reference_outputs(self):
        for raw, window, expected in (
            ("020405b4010303060101080a112233440000000004020000", 65535, "65535_2-1-3-1-1-8-4-0-0_1460_6"),  # macOS
            ("020405b40103030801010402", 64240, "64240_2-1-3-1-1-4_1460_8"),  # Windows 11
            ("", 8192, "8192_00_00_00"),
        ):
            opts, mss, ws = probe.parse_tcp_options(bytes.fromhex(raw))
            self.assertEqual(probe.build_ja4t(window, opts, mss, ws), expected)


class HpackTests(unittest.TestCase):
    def test_rfc7541_huffman_examples(self):
        for raw, text in (("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"), ("a8eb10649cbf", "no-cache"),
                          ("25a849e95ba97d7f", "custom-key"), ("25a849e95bb8e8b4bf", "custom-value")):
            self.assertEqual(probe._hpack_huff_decode(bytes.fromhex(raw)), text)


class NetworkTypeTests(unittest.TestCase):
    def test_fixed_line_brands_and_substrings(self):
        for isp in ("KDDI CORPORATION", "NTT DOCOMO BUSINESS, Inc.", "Vodafone GmbH"):
            self.assertFalse(probe.infer_mobile({"isp": isp}), isp)
        self.assertTrue(probe.infer_mobile({"asn": "AS9605", "isp": "NTT DOCOMO, INC."}))
        for isp in ("Dmitry Ivanov", "Lawson Telecom"):
            self.assertFalse(probe.infer_datacenter({"isp": isp}), isp)
        for isp in ("DMIT Cloud Services", "OVH SAS", "AWS EC2 (us-east-1)", "IT7 Networks"):
            self.assertTrue(probe.infer_datacenter({"isp": isp}), isp)


if __name__ == "__main__":
    unittest.main()
