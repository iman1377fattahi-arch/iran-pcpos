"""SEP (Saman Electronic Payment) SSP1126 PC-POS driver over TCP, default port 1197.

Pure Python 3.8+, no dependencies (DES is implemented here, only for the message MAC).

Written from the community, reverse-engineered protocol description (MIT):
https://github.com/vhidvz/saman-payment-pos  (PROTOCOL.md). It is NOT vendor documentation
and is not affiliated with Saman Bank or SEP. Financial software: read the README first.

Request : bare ISO-8583 message (no length, no header)
Response: 2-byte length + 5-byte header 60 00 00 00 00 + ISO-8583 message
MAC     : DE64 = last block of DES-CBC (fixed key) over the message without DE64

Safety rule: a result is reported as a definite success or failure only when the terminal
said so clearly. Everything else returns NO result_code, so the caller treats it as
"unknown" and a human checks the receipt before charging again.

Command line (no money involved):
    iran-pcpos test 192.168.1.50 1197    # connection test   (same as: python -m iran_pcpos test ...)
    iran-pcpos ops  192.168.1.50 1197    # which operations the terminal allows
"""
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

LOG_PATH = None  # set to a Path to log raw frames. Frames can contain card data: keep it off in production.
MAC_KEY = bytes.fromhex("23ABE182CAB5647D")
COMPONENT_VERSION = "1.4.3.0"

# --------------------------------------------------------------------- DES ---
_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23,
      24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
def _sboxes():
    # canonical S-box tables (4 rows x 16 columns each)
    return [
        [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7], [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
         [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0], [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
        [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10], [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
         [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15], [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
        [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8], [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
         [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7], [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
        [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15], [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
         [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4], [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
        [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9], [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
         [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14], [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
        [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11], [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
         [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6], [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
        [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1], [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
         [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2], [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
        [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7], [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
         [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8], [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]],
    ]


SBOX = _sboxes()


def _permute(value: int, width: int, table) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (width - pos)) & 1)
    return out


def des_encrypt_block(block: bytes, key: bytes) -> bytes:
    k = _permute(int.from_bytes(key, "big"), 64, _PC1)
    c, d = k >> 28, k & 0xFFFFFFF
    subkeys = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        subkeys.append(_permute((c << 28) | d, 56, _PC2))
    v = _permute(int.from_bytes(block, "big"), 64, _IP)
    left, right = v >> 32, v & 0xFFFFFFFF
    for sk in subkeys:
        x = _permute(right, 32, _E) ^ sk
        y = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 0x3F
            row = ((six >> 4) & 2) | (six & 1)
            y = (y << 4) | SBOX[i][row][(six >> 1) & 0xF]
        left, right = right, left ^ _permute(y, 32, _P)
    return _permute((right << 32) | left, 64, _FP).to_bytes(8, "big")


def compute_mac(body: bytes) -> bytes:
    data = body + b"\x00" * (-len(body) % 8)
    block = b"\x00" * 8
    for i in range(0, len(data), 8):
        block = des_encrypt_block(bytes(a ^ b for a, b in zip(data[i:i + 8], block)), MAC_KEY)
    return block


# ---------------------------------------------------------------- ISO-8583 ---
# (kind, length, length-prefix digits) -- kind: n = packed BCD, a = ascii, b = binary
FIELDS = {2: ("n", 19, 2), 3: ("n", 6, 0), 4: ("n", 12, 0), 5: ("n", 12, 0), 6: ("n", 12, 0), 7: ("n", 10, 0), 8: ("n", 8, 0),
          9: ("n", 8, 0), 10: ("n", 8, 0), 11: ("n", 6, 0), 12: ("n", 6, 0), 13: ("n", 4, 0), 14: ("n", 4, 0), 15: ("n", 6, 0),
          16: ("n", 4, 0), 17: ("n", 4, 0), 18: ("n", 4, 0), 19: ("n", 3, 0), 20: ("n", 3, 0), 21: ("n", 3, 0), 22: ("n", 3, 0),
          23: ("n", 3, 0), 24: ("n", 3, 0), 25: ("n", 2, 0), 26: ("n", 2, 0), 27: ("n", 1, 0), 28: ("n", 9, 0), 29: ("n", 9, 0),
          30: ("n", 9, 0), 31: ("n", 9, 0), 32: ("n", 11, 2), 33: ("n", 11, 2), 34: ("b", 28, 2), 35: ("b", 37, 2),
          36: ("a", 104, 3), 37: ("a", 12, 0), 38: ("a", 6, 0), 39: ("a", 2, 0), 40: ("a", 3, 0), 41: ("a", 8, 0),
          42: ("a", 15, 0), 43: ("a", 40, 0), 44: ("a", 25, 2), 45: ("a", 76, 2), 46: ("a", 999, 3), 47: ("a", 999, 3),
          48: ("a", 999, 3), 49: ("a", 3, 0), 50: ("a", 3, 0), 51: ("a", 3, 0), 52: ("b", 8, 0), 53: ("n", 16, 0),
          54: ("a", 120, 3), 64: ("b", 8, 0), 65: ("b", 8, 0), 66: ("n", 1, 0)}
for _f in range(55, 64):
    FIELDS[_f] = ("a", 999, 3)


def pack(fields: dict) -> bytes:
    """fields: {number: str}. Adds DE64 with the MAC."""
    numbers = sorted(set(fields) | {64})
    bitmap = bytearray(8)
    for n in numbers:
        bitmap[(n - 1) // 8] |= 0x80 >> ((n - 1) % 8)
    out = bytearray(b"\x03\x00") + bitmap
    for n in numbers:
        if n == 64:
            continue
        kind, length, prefix = FIELDS[n]
        value = fields[n]
        if len(value) > length:
            raise ValueError(f"field {n} too long")
        if prefix == 2:
            out += bytes.fromhex(f"{len(value):02d}")
        elif prefix == 3:
            out += bytes.fromhex(f"{len(value):04d}")
        if kind == "n":
            digits = value if prefix else value.zfill(length)
            if len(digits) % 2:
                digits = "0" + digits
            out += bytes.fromhex(digits)
        elif kind == "a":
            raw = value.encode("cp1256", "replace")
            out += raw if prefix else raw.ljust(length, b" ")
        else:
            raise ValueError("binary fields are not sent")
    return bytes(out) + compute_mac(bytes(out))


def unpack(msg: bytes) -> dict:
    if len(msg) < 18 or msg[:2] != b"\x03\x00":
        raise ValueError("not an SSP1126 message")
    present, off = [], 2
    primary = msg[off:off + 8]
    off += 8
    present += [i + 1 for i in range(1, 64) if primary[i // 8] & (0x80 >> (i % 8))]
    if primary[0] & 0x80:
        second = msg[off:off + 8]
        off += 8
        present += [65 + i for i in range(64) if second[i // 8] & (0x80 >> (i % 8))]
    out = {}
    for n in present:
        if n not in FIELDS:
            raise ValueError(f"unknown field {n}")
        kind, size, prefix = FIELDS[n]
        if prefix:
            nbytes = 1 if prefix == 2 else 2
            size = int(msg[off:off + nbytes].hex())
            off += nbytes
        nbytes = (size + 1) // 2 if kind == "n" else size
        raw = msg[off:off + nbytes]
        if len(raw) != nbytes:
            raise ValueError("message is shorter than its fields")
        off += nbytes
        if kind == "n":
            hexed = raw.hex()
            out[n] = hexed[len(hexed) - size:]
        elif kind == "a":
            out[n] = raw.rstrip(b"\x00").decode("cp1256", "replace").strip()
        else:
            out[n] = raw.hex()
    return out


def mac_ok(msg: bytes) -> bool:
    return len(msg) > 8 and compute_mac(msg[:-8]) == msg[-8:]


# ------------------------------------------------------------- conversation ---
# Terminal's own code table (private to this protocol, not standard ISO-8583).
CODES = {"00": "تراکنش موفق", "01": "کارت بیرون کشیده شد", "02": "مبلغ کمتر از حداقل مجاز است", "04": "اطلاعات نامعتبر",
         "07": "مجوز این عملیات وجود ندارد", "09": "پایانه نامعتبر", "12": "تراکنش نامعتبر", "30": "خطای قالب داده",
         "33": "تاریخ انقضای کارت گذشته است", "38": "تعداد رمز اشتباه بیش از حد", "51": "موجودی کافی نیست",
         "55": "رمز کارت اشتباه است", "57": "تراکنش برای دارنده کارت مجاز نیست", "58": "تراکنش برای این پایانه مجاز نیست",
         "61": "مبلغ بیش از حد مجاز", "68": "پاسخ به‌موقع نرسید", "69": "تعداد رمز اشتباه بیش از حد", "71": "پایانه نامعتبر",
         "75": "تعداد رمز اشتباه بیش از حد", "78": "کارت غیرفعال است", "79": "مبلغ نامعتبر", "96": "خطای نامشخص",
         "97": "ارتباط با مرکز برقرار نشد", "98": "انصراف روی دستگاه", "99": "کارت به‌موقع کشیده نشد"}
# Only these mean "certainly no money was taken". Any other non-00 code is treated as unknown.
DEFINITE_FAIL = {"01", "02", "04", "07", "09", "12", "30", "33", "38", "51", "55", "57", "58", "61", "69", "71", "75", "78", "79", "98", "99"}


def log(line: str) -> None:
    if LOG_PATH is None:
        return
    try:
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > 1_000_000:
            LOG_PATH.replace(LOG_PATH.with_suffix(".old.log"))
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {line}\n")
    except OSError:
        pass


class Link:
    def __init__(self, ip: str, port: int):
        self.sock = socket.create_connection((ip, port), timeout=10)
        self.terminal = None
        self.frames = []

    def _exact(self, n: int, deadline: float) -> bytes:
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout()
            self.sock.settimeout(left)
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("terminal closed the connection")
            buf += chunk
        return buf

    def receive(self, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        length = int.from_bytes(self._exact(2, deadline), "big")
        if not 5 < length <= 4000:
            raise ValueError("bad frame length")
        body = self._exact(length, deadline)
        msg = body[5:]
        self.frames.append(msg.hex())
        log("< " + msg.hex())
        if not mac_ok(msg):
            raise ValueError("bad MAC in terminal response")
        fields = unpack(msg)
        if fields.get(41):
            self.terminal = fields[41]
        return fields

    def send(self, fields: dict) -> None:
        msg = pack(fields)
        log("> " + msg.hex())
        self.sock.sendall(msg)

    @staticmethod
    def base(proc: str) -> dict:
        now = datetime.now()
        return {3: proc, 12: now.strftime("%H%M%S"), 13: now.strftime("%m%d"), 25: "14"}

    def ack(self) -> None:
        f = self.base("000004")
        if self.terminal:
            f[41] = self.terminal
        self.send(f)

    def close(self) -> None:
        try:
            self.send(self.base("000001"))  # Dispose: ends every transaction
        except OSError:
            pass
        self.sock.close()


def sale_fields(amount: int) -> dict:
    f = Link.base("000000")
    f.update({4: str(amount), 46: "300", 49: "364", 57: COMPONENT_VERSION})
    # DE63 must stay empty: filling it turns the sale into an "identified purchase"
    return f


def connection_test(ip: str, port: int) -> dict:
    """No money involved (processing code 410000)."""
    link = Link(ip, port)
    steps = []
    try:
        f = link.base("410000")
        f[49] = "364"
        link.send(f)
        first = link.receive(10)
        steps.append(first)
        if first.get(39) == "15":
            for _ in range(4):
                r = link.receive(10)
                steps.append(r)
                if r.get(3, "").endswith("003"):
                    link.ack()
                if r.get(39) == "17":
                    return {"ok": True, "terminal": link.terminal, "steps": steps}
        return {"ok": False, "terminal": link.terminal, "steps": steps}
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}", "terminal": link.terminal, "steps": steps}
    finally:
        link.close()


OPERATIONS = ("balance", "bill", "report", "mci_bill", "pin_charge", "purchase", "topup", "tci_bill", "payment_service")


def authorized_operations(ip: str, port: int) -> dict:
    """Asks the terminal which operations are enabled. No money, no card (processing code 390000)."""
    link = Link(ip, port)
    try:
        f = link.base("390000")
        f[49] = "364"
        link.send(f)
        if link.receive(10).get(39) != "15":
            return {"ok": False, "error": "terminal did not accept the request"}
        r = link.receive(10)
        if r.get(3) != "390001":
            return {"ok": False, "error": f"unexpected reply {r.get(3)} / {r.get(39)}"}
        parts = (r.get(48) or "").split("*")
        return {"ok": True, "terminal": link.terminal, "raw": r.get(48), "version": r.get(57),
                "allowed": {name: i < len(parts) and parts[i] == "1" for i, name in enumerate(OPERATIONS)}}
    except (OSError, ValueError) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    finally:
        link.close()


def _transact(ip: str, port: int, request: dict, timeout: float) -> dict:
    """One card transaction. Returns result_code only when the outcome is certain."""
    link = Link(ip, port)  # a failed connect raises OSError before anything was sent
    out = {"ok": True, "success": False}

    def unknown(why: str) -> dict:
        out.pop("result_code", None)
        out["success"] = False
        out["result_text"] = why + " — رسید دستگاه را بررسی کنید و دوباره کارت نکشید"
        return out

    try:
        link.send(request)
        first = link.receive(10)
        if first.get(39) != "15":
            code = first.get(39, "")
            if code in DEFINITE_FAIL:
                out.update(result_code=code, result_text=CODES.get(code, "ناموفق"))
                return out
            return unknown(f"پاسخ اول دستگاه غیرمنتظره بود (کد {code or '—'})")
        deadline = time.monotonic() + timeout
        result = None
        while result is None:
            r = link.receive(max(1, deadline - time.monotonic()))
            proc, code = r.get(3, ""), r.get(39, "")
            if proc == "000008":
                result = r
            elif proc.endswith("003") and proc != "000000":
                link.ack()  # middle step: the card was read
            elif code and code not in ("15", "17"):
                if code in DEFINITE_FAIL:
                    out.update(result_code=code, result_text=CODES.get(code, "ناموفق"))
                    return out
                return unknown(f"{CODES.get(code, 'کد ناشناخته')} (کد {code})")
            elif code == "17":
                return unknown("دستگاه کار را بدون نتیجه‌ی مالی تمام کرد")
        code = result.get(39, "")
        out.update(
            rrn=result.get(37) or None,
            trace=result.get(38) or result.get(11) or None,
            terminal=result.get(41) or link.terminal,
            card_masked=result.get(62) or None,
            fields={str(k): v for k, v in result.items() if k != 64},
        )
        link.ack()
        done = False
        try:
            done = link.receive(10).get(39) == "17"
        except (OSError, ValueError):
            pass
        if code == "00":
            if not done:
                out["rrn_guess"] = out.pop("rrn", None)
                return unknown("دستگاه موفق گفت ولی پیام پایانی نرسید")
            out.update(result_code="00", success=True, result_text=CODES["00"])
            return out
        if code in DEFINITE_FAIL:
            out.update(result_code=code, result_text=CODES.get(code, "ناموفق"))
            return out
        return unknown(f"{CODES.get(code, 'کد ناشناخته')} (کد {code or '—'})")
    except (OSError, ValueError) as e:
        log(f"! {type(e).__name__}: {e}")
        return unknown("ارتباط با دستگاه در میانه‌ی کار قطع یا نامعتبر شد")
    finally:
        out["raw_response"] = " | ".join(link.frames)[:600]
        link.close()


def _digits(value) -> int:
    v = str(value or "").strip().replace(",", "")  # an inquiry returns the amount as "955,000"
    return int(v) if v.isdigit() else 0


def purchase(ip: str, port: int, amount: int, timeout: float = 100) -> dict:
    """Run one sale. amount is in Rials."""
    out = _transact(ip, port, sale_fields(amount), timeout)
    fields = out.get("fields") or {}
    if fields:
        # the amount the terminal reports; the caller refuses the sale if it differs from what it asked
        seen = [v for v in (_digits(fields.get("4")), _digits(fields.get("6"))) if v]
        out["amount"] = amount if amount in seen else (seen[0] if seen else None)
    return out


SERVICES = ("topup", "mci_inquiry", "mci_pay", "bill_pay")


def bill_fields(bill_id: str, pay_id: str) -> dict:
    """Pay any utility bill by bill id and payment id (processing code 400000)."""
    bill_id, pay_id = str(bill_id).lstrip("0"), str(pay_id).lstrip("0")
    if not all(v.isascii() and v.isdigit() and 6 <= len(v) <= 13 for v in (bill_id, pay_id)):
        raise ValueError("invalid bill ids")
    f = Link.base("400000")
    f.update({46: "200", 49: "364", 60: bill_id, 61: pay_id})
    return f


def service_fields(op: str, number: str, bill_type: int = 1) -> dict:
    """Mobile top-up, or MCI (Hamrah Aval) bill by phone number. bill_type: 1 mid-term, 2 end-term."""
    if op not in SERVICES or not (len(number) == 11 and number.isdigit() and number.startswith("09")):
        raise ValueError("invalid service request")
    if op == "topup":
        f = Link.base("370000")
        f.update({49: "364", 60: number})
        return f
    if bill_type not in (1, 2):
        raise ValueError("invalid bill type")
    f = Link.base("170000")
    # 100 = inquiry (as in the reference code); 200 = pay (from the protocol table only, no reference code)
    f.update({46: "100" if op == "mci_inquiry" else "200", 49: "364", 60: number, 61: str(bill_type)})
    return f


def service(ip: str, port: int, op: str, number: str, bill_type: int = 1, timeout: float = 100,
            bill_id: str = "", pay_id: str = "") -> dict:
    request = bill_fields(bill_id, pay_id) if op == "bill_pay" else service_fields(op, number, bill_type)
    out = _transact(ip, port, request, timeout)
    fields = out.get("fields") or {}
    if fields:
        # where the amount comes back differs per operation and is unverified; report what is there
        out["amount"] = _digits(fields.get("54")) or _digits(fields.get("6")) or _digits(fields.get("4")) or None
    return out


def main(argv=None) -> None:
    """Command line entry point (also installed as `iran-pcpos`)."""
    import json
    global LOG_PATH
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "saman":  # `iran-pcpos saman test ...` also works
        args = args[1:]
    if "--log" in args:
        i = args.index("--log")
        LOG_PATH = Path(args[i + 1])
        del args[i:i + 2]
    if len(args) >= 2 and args[0] in ("test", "ops"):
        fn = connection_test if args[0] == "test" else authorized_operations
        print(json.dumps(fn(args[1], int(args[2]) if len(args) > 2 else 1197), ensure_ascii=False, indent=2))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
