"""Mellat Bank PC-POS over TCP (binary TLV frames). EXPERIMENTAL, purchase only.

Reverse-engineered from a real terminal; not vendor documentation and not affiliated with Bank Mellat.
Only the purchase request is implemented. Verified on a real terminal: the request is accepted, a
successful sale (code "00") and "customer cancelled on the terminal" (code "FU") were observed.
Every other result code has never been seen, so it is reported as UNKNOWN (see below).

Frame (both directions):  4 ASCII digits = total length (including these 4)  +  TLV fields
                          +  CRC-16/ARC of the TLV part, little-endian.
TLV: 1 byte tag, 1 byte length, value.

Safety rule (same as the Saman driver): `result_code` is returned only when the outcome is certain.
A lost connection, a timeout, a bad CRC, an unreadable reply, an unknown code or an amount that differs from
the request gives NO `result_code`: a human must check the terminal receipt before charging again.
A failed connect raises OSError and means nothing was sent.
"""
import socket

CODES = {"00": "approved / تراکنش موفق", "FU": "cancelled on the terminal / انصراف روی پوز"}
DEFINITE_FAIL = {"FU"}
UNKNOWN_TEXT = "unknown result: check the terminal receipt and do NOT charge again / نتیجه نامشخص: رسید دستگاه را ببینید و دوباره کارت نکشید"


def crc16_arc(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def bcd(amount: int) -> bytes:
    digits = str(amount)
    if len(digits) % 2:
        digits = "0" + digits
    return bytes.fromhex(digits)


def build_frame(amount: int) -> bytes:
    """Purchase request for `amount` Rial."""
    if isinstance(amount, bool) or not isinstance(amount, int) or not 0 < amount < 10 ** 12:
        raise ValueError("amount must be a positive integer (Rial)")
    body = (
        tlv(0xA0, b".NET")                      # client identification, copied from a working client
        + tlv(0xA1, bytes([0x01, 0x05, 0x00]))  # (meaning of A0/A1/A2/A4/B6/B9 is not known)
        + tlv(0xA2, b"\x01")
        + tlv(0xA4, b"1")
        + tlv(0xB0, bcd(amount))                # amount, packed BCD
        + tlv(0xB6, b" ")
        + tlv(0xB9, b" ")
    )
    length = f"{4 + len(body) + 2:04d}".encode("ascii")
    return length + body + crc16_arc(body).to_bytes(2, "little")


def parse(resp: bytes) -> dict:
    """Parse a reply frame. Raises ValueError for a malformed frame."""
    if len(resp) < 6 or not resp[:4].isdigit():
        raise ValueError("not a Mellat frame")
    if int(resp[:4]) != len(resp):
        raise ValueError("length field does not match the received length")
    body, crc = resp[4:-2], resp[-2:]
    fields, i = {}, 0
    while i < len(body):
        if i + 2 > len(body):
            raise ValueError("truncated field")
        tag, n = body[i], body[i + 1]
        if i + 2 + n > len(body):
            raise ValueError("truncated field value")
        fields[f"{tag:02x}"] = body[i + 2:i + 2 + n]
        i += 2 + n
    text = lambda t: fields[t].decode("ascii", "replace") if t in fields else None
    digits = lambda t: fields[t].hex() if t in fields else None
    return {
        "crc_ok": crc16_arc(body).to_bytes(2, "little") == crc,
        "code": text("c0"),
        "amount": int(digits("b0")) if "b0" in fields and digits("b0").isdigit() else None,
        "date": text("c3"),
        "time": text("c4"),
        "message": text("ba"),
        "card_masked": f"{digits('c6')}**{digits('c5')}" if "c5" in fields and "c6" in fields else None,
        # The meaning of these is a GUESS from a few samples; compare with the printed receipt.
        "rrn_guess": digits("c2"),
        "counter_guess": digits("c1"),
        "terminal_guess": digits("c7"),
        "fields": {t: v.hex() for t, v in fields.items()},
    }


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_frame(sock: socket.socket) -> bytes:
    head = _recv_exact(sock, 4)
    if len(head) < 4 or not head.isdigit():
        return head
    return head + _recv_exact(sock, int(head) - 4)  # the length includes the 4 digits


def purchase(ip: str, port: int, amount: int, timeout: float = 90) -> dict:
    """Send one purchase of `amount` Rial and wait for the customer. See the safety rule in the module docstring."""
    frame = build_frame(amount)
    sock = socket.create_connection((ip, port), timeout=10)  # OSError here = nothing was sent
    out = {"ok": True, "success": False, "result_text": UNKNOWN_TEXT}
    try:
        with sock:
            sock.settimeout(timeout)
            sock.sendall(frame)
            resp = _read_frame(sock)
    except (OSError, ValueError):
        return out
    out["raw_response"] = resp.hex(" ")
    try:
        p = parse(resp)
    except ValueError:
        return out
    out.update({k: p[k] for k in ("date", "time", "card_masked", "rrn_guess", "terminal_guess", "amount")})
    code = p["code"]
    if not p["crc_ok"] or code is None:
        return out
    if code == "00" and p["amount"] is not None and p["amount"] != amount:
        out["result_text"] = "amount in the reply differs from the request: " + UNKNOWN_TEXT
        return out
    if code == "00" or code in DEFINITE_FAIL:
        out.update(result_code=code, success=code == "00", result_text=CODES[code])
    return out
