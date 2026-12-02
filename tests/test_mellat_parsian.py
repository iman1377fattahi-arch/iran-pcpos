"""Mellat and Parsian purchase drivers against an in-process fake terminal (no hardware, no money)."""
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from saman_pcpos import mellat, parsian  # noqa: E402


class Fake:
    """Accepts one connection, records the request, then sends `reply` (bytes) or closes if reply is None."""

    def __init__(self, reply, hold=0.0):
        self.reply, self.request, self.hold = reply, b"", hold
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        conn, _ = self.server.accept()
        conn.settimeout(5)
        try:
            self.request = conn.recv(4096)
            if self.hold:
                threading.Event().wait(self.hold)
            if self.reply is not None:
                conn.sendall(self.reply)
        except OSError:
            pass
        finally:
            conn.close()
            self.server.close()

    def done(self):
        self.thread.join(5)


def mellat_reply(code="00", amount=50000, bad_crc=False, extra=None):
    f = [(0xC0, code.encode()), (0xB0, mellat.bcd(amount)), (0xC3, b"20261202"), (0xC4, b"101010"), (0xC5, bytes.fromhex("1234")), (0xC6, bytes.fromhex("603799"))]
    f += extra or []
    body = b"".join(mellat.tlv(t, v) for t, v in f)
    crc = mellat.crc16_arc(body) ^ (1 if bad_crc else 0)
    return f"{4 + len(body) + 2:04d}".encode() + body + crc.to_bytes(2, "little")


def parsian_reply(code="00", amount=50000):
    inner = parsian.field("RS", code) + parsian.field("AM", str(amount)) + parsian.field("TI", "20261202-101010") + parsian.field("RN", "123456789012") + parsian.field("TR", "654321") + parsian.field("TM", "12345678") + parsian.field("PN", "603799******1234")
    body = parsian.field("RS", inner)
    return (f"{len(body):04d}" + body).encode()


class MellatTests(unittest.TestCase):
    def test_crc_standard_vector(self):
        self.assertEqual(mellat.crc16_arc(b"123456789"), 0xBB3D)  # CRC-16/ARC check value

    def test_request_layout(self):
        f = mellat.build_frame(50000)
        self.assertEqual(int(f[:4]), len(f))
        body = f[4:-2]
        self.assertEqual(mellat.crc16_arc(body).to_bytes(2, "little"), f[-2:])
        self.assertIn(bytes([0xB0, 3, 0x05, 0x00, 0x00]), body)  # amount 50000 as packed BCD (odd digit count gets a leading 0)

    def test_success(self):
        t = Fake(mellat_reply())
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertTrue(r["success"])
        self.assertEqual((r["result_code"], r["amount"]), ("00", 50000))
        self.assertEqual(t.request, mellat.build_frame(50000))

    def test_cancel_is_definite_failure(self):
        t = Fake(mellat_reply("FU"))
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertEqual((r["success"], r["result_code"]), (False, "FU"))

    def test_unseen_code_is_unknown(self):
        t = Fake(mellat_reply("51"))
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertFalse(r["success"])
        self.assertNotIn("result_code", r)

    def test_bad_crc_is_unknown(self):
        t = Fake(mellat_reply(bad_crc=True))
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertNotIn("result_code", r)

    def test_amount_mismatch_is_unknown(self):
        t = Fake(mellat_reply(amount=60000))
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertNotIn("result_code", r)
        self.assertFalse(r["success"])

    def test_closed_without_reply_is_unknown(self):
        t = Fake(None)
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertNotIn("result_code", r)
        self.assertIn("do NOT charge again", r["result_text"])

    def test_timeout_is_unknown(self):
        t = Fake(mellat_reply(), hold=1.5)
        r = mellat.purchase("127.0.0.1", t.port, 50000, timeout=0.3)
        t.done()
        self.assertNotIn("result_code", r)

    def test_garbage_is_unknown_and_bad_amount_refused(self):
        t = Fake(b"hello world")
        self.assertNotIn("result_code", mellat.purchase("127.0.0.1", t.port, 50000, timeout=5))
        t.done()
        for bad in (0, -5, 1.5, True, "100"):
            with self.assertRaises(ValueError):
                mellat.build_frame(bad)

    def test_connect_failure_raises(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        with self.assertRaises(OSError):
            mellat.purchase("127.0.0.1", port, 50000, timeout=1)


class ParsianTests(unittest.TestCase):
    def test_request_exact(self):
        self.assertEqual(parsian.build_frame(50000), b"0040RQ035PR006000000AM00550000CU003364PD0011")

    def test_success(self):
        t = Fake(parsian_reply())
        r = parsian.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertTrue(r["success"])
        self.assertEqual((r["result_code"], r["rrn"], r["amount"]), ("00", "123456789012", 50000))
        self.assertEqual(t.request, parsian.build_frame(50000))

    def test_cancel_is_definite_failure(self):
        t = Fake(parsian_reply("99"))
        r = parsian.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertEqual((r["success"], r["result_code"]), (False, "99"))

    def test_unseen_code_and_amount_mismatch_are_unknown(self):
        for reply in (parsian_reply("51"), parsian_reply(amount=70000), b"0003abc", b"not a frame", b""):
            t = Fake(reply)
            r = parsian.purchase("127.0.0.1", t.port, 50000, timeout=5)
            t.done()
            self.assertNotIn("result_code", r, reply)
            self.assertFalse(r["success"])

    def test_closed_without_reply_is_unknown(self):
        t = Fake(None)
        r = parsian.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertNotIn("result_code", r)

    def test_bad_amount_refused(self):
        for bad in (0, -1, 2.5, False):
            with self.assertRaises(ValueError):
                parsian.build_frame(bad)


if __name__ == "__main__":
    unittest.main()
