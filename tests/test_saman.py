"""Tests with an in-process fake terminal: no hardware, no network, no money.

    python -m unittest discover -s tests -v
"""
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from iran_pcpos import saman as s  # noqa: E402
from iran_pcpos import bill_ids  # noqa: E402


def frame(fields: dict, corrupt_mac: bool = False) -> bytes:
    msg = s.pack(fields)
    if corrupt_mac:
        msg = msg[:-1] + bytes([msg[-1] ^ 1])
    return (5 + len(msg)).to_bytes(2, "big") + b"\x60\x00\x00\x00\x00" + msg


class FakeTerminal:
    """Plays a scripted conversation. script: list of ('send', frame_bytes) / ('expect', None) / ('close', None)."""

    def __init__(self, script):
        self.script, self.requests = script, []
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
            for step, data in self.script:
                if step == "expect":
                    raw = conn.recv(4096)
                    self.requests.append(s.unpack(raw) if raw else {})
                elif step == "send":
                    conn.sendall(data)
                elif step == "close":
                    break
        except OSError:
            pass
        finally:
            try:
                conn.recv(4096)  # the driver's Dispose message
            except OSError:
                pass
            conn.close()
            self.server.close()

    def done(self):
        self.thread.join(5)


def sale_script(code="00", extra=None):
    result = {3: "000008", 39: code, 4: "000000050000", 37: "123456789012", 38: "654321", 41: "12345678", 62: "603799******1234"}
    result.update(extra or {})
    return [("expect", None), ("send", frame({3: "000000", 39: "15", 41: "12345678"})), ("send", frame({3: "000003", 41: "12345678"})), ("expect", None),
            ("send", frame(result)), ("expect", None), ("send", frame({3: "000008", 39: "17", 41: "12345678"}))]


class Des(unittest.TestCase):
    def test_standard_vector(self):
        # FIPS 46 example: key 133457799BBCDFF1, plaintext 0123456789ABCDEF
        out = s.des_encrypt_block(bytes.fromhex("0123456789ABCDEF"), bytes.fromhex("133457799BBCDFF1"))
        self.assertEqual(out.hex().upper(), "85E813540F0AB405")

    def test_pack_unpack_and_mac(self):
        msg = s.pack({3: "400000", 12: "101010", 13: "1201", 25: "14", 46: "200", 49: "364", 60: "1234567890123", 61: "123456789"})
        self.assertTrue(s.mac_ok(msg))
        f = s.unpack(msg)
        self.assertEqual((f[3], f[46], f[60], f[61]), ("400000", "200", "1234567890123", "123456789"))
        self.assertFalse(s.mac_ok(msg[:-1] + bytes([msg[-1] ^ 1])))


class Flows(unittest.TestCase):
    def test_purchase_success(self):
        t = FakeTerminal(sale_script())
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertTrue(r["success"])
        self.assertEqual((r["result_code"], r["rrn"], r["amount"]), ("00", "123456789012", 50000))
        req = t.requests[0]
        self.assertEqual((req[3], req[4], req[46], req[49]), ("000000", "000000050000", "300", "364"))
        self.assertNotIn(63, req)  # DE63 must stay empty, otherwise it becomes an "identified purchase"

    def test_declined_is_a_definite_failure(self):
        t = FakeTerminal(sale_script("51"))
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertFalse(r["success"])
        self.assertEqual(r["result_code"], "51")

    def test_cancelled_on_device(self):
        t = FakeTerminal(sale_script("98"))
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertEqual((r["success"], r["result_code"]), (False, "98"))

    def test_connection_lost_is_unknown_not_failure(self):
        t = FakeTerminal([("expect", None), ("send", frame({3: "000000", 39: "15"})), ("send", frame({3: "000003"})), ("expect", None), ("close", None)])
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertFalse(r["success"])
        self.assertNotIn("result_code", r)  # no code = the caller must treat it as UNKNOWN
        self.assertIn("دوباره کارت نکشید", r["result_text"])

    def test_bad_mac_is_unknown(self):
        t = FakeTerminal([("expect", None), ("send", frame({3: "000000", 39: "15"}, corrupt_mac=True))])
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertNotIn("result_code", r)

    def test_success_without_final_message_is_unknown(self):
        script = sale_script()[:-2] + [("close", None)]  # result 00 arrives, but the closing 17 never does
        t = FakeTerminal(script)
        r = s.purchase("127.0.0.1", t.port, 50000, timeout=5)
        t.done()
        self.assertFalse(r["success"])
        self.assertNotIn("result_code", r)

    def test_bill_by_ids(self):
        bill, pay = bill_ids.make_pair("77483178000", 2, 955)
        t = FakeTerminal(sale_script())
        r = s.service("127.0.0.1", t.port, "bill_pay", "", bill_id=bill, pay_id=pay, timeout=5)
        t.done()
        req = t.requests[0]
        self.assertEqual((req[3], req[46], req[60], req[61]), ("400000", "200", bill, pay))
        self.assertTrue(r["success"])

    def test_mci_inquiry_and_topup_fields(self):
        for op, proc, de46 in (("mci_inquiry", "170000", "100"), ("mci_pay", "170000", "200"), ("topup", "370000", None)):
            t = FakeTerminal(sale_script())
            s.service("127.0.0.1", t.port, op, "09120000000", 1, timeout=5)
            t.done()
            req = t.requests[0]
            self.assertEqual((req[3], req.get(46), req[60]), (proc, de46, "09120000000"))
        with self.assertRaises(ValueError):
            s.service_fields("topup", "12345")

    def test_connection_test(self):
        t = FakeTerminal([("expect", None), ("send", frame({3: "410000", 39: "15", 41: "12345678"})), ("send", frame({3: "410001", 39: "17", 41: "12345678"}))])
        r = s.connection_test("127.0.0.1", t.port)
        t.done()
        self.assertTrue(r["ok"])
        self.assertEqual(r["terminal"], "12345678")

    def test_authorized_operations(self):
        t = FakeTerminal([("expect", None), ("send", frame({3: "390000", 39: "15"})), ("send", frame({3: "390001", 48: "1*1*1*0*1*1*1*1*1*", 57: "10.066.00PO"}))])
        r = s.authorized_operations("127.0.0.1", t.port)
        t.done()
        self.assertTrue(r["ok"])
        self.assertTrue(r["allowed"]["purchase"])
        self.assertFalse(r["allowed"]["mci_bill"])

    def test_no_logging_by_default(self):
        self.assertIsNone(s.LOG_PATH)


class BillIds(unittest.TestCase):
    def test_valid_pair_and_amount(self):
        bill, pay = bill_ids.make_pair("77483178000", 2, 955)
        r = bill_ids.validate(bill, pay)
        self.assertEqual((r["amount"], r["kind"]), (955000, "electricity"))

    def test_typo_is_rejected(self):
        bill, pay = bill_ids.make_pair("77483178000", 5, 1100)
        bad = pay[:-1] + str((int(pay[-1]) + 1) % 10)
        self.assertIsNone(bill_ids.validate(bill, bad))
        self.assertIsNone(bill_ids.validate(bill, bill))
        self.assertIsNone(bill_ids.validate("12", "34"))

    def test_barcode(self):
        bill, pay = bill_ids.make_pair("12345678000", 5, 1100)
        code = bill.zfill(13) + pay.zfill(13)
        self.assertEqual(len(code), 26)
        self.assertEqual(bill_ids.from_barcode(code)["kind"], "mobile")
        self.assertIsNone(bill_ids.from_barcode(code[:-1]))


if __name__ == "__main__":
    unittest.main()
