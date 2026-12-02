"""Parsian (PEC) PC-POS over TCP (ASCII frames). EXPERIMENTAL, purchase only.

Reverse-engineered from a real terminal; not vendor documentation and not affiliated with Parsian or PEC.
Only the purchase request is implemented. Verified on a real terminal: the request is accepted, a successful
sale (code "00") and "customer cancelled on the terminal" (code "99") were observed. Every other result code
has never been seen, so it is reported as UNKNOWN (see below).

Frame (both directions):  4 digits = length of the rest  +  outer field.
Field:  2-letter tag + 3-digit length + value; fields nest. Request outer tag "RQ", reply outer tag "RS".

Safety rule (same as the Saman driver): `result_code` is returned only when the outcome is certain.
A lost connection, a timeout, an unreadable reply, an unknown code or an amount that differs from the request
gives NO `result_code`: a human must check the terminal receipt before charging again.
A failed connect raises OSError and means nothing was sent.
"""
import socket

CODES = {"00": "approved / تراکنش موفق", "99": "cancelled on the terminal / انصراف روی پوز"}
DEFINITE_FAIL = {"99"}
UNKNOWN_TEXT = "unknown result: check the terminal receipt and do NOT charge again / نتیجه نامشخص: رسید دستگاه را ببینید و دوباره کارت نکشید"


def field(tag: str, value: str) -> str:
    return f"{tag}{len(value):03d}{value}"


def build_frame(amount: int) -> bytes:
    """Purchase request for `amount` Rial."""
    if isinstance(amount, bool) or not isinstance(amount, int) or not 0 < amount < 10 ** 12:
        raise ValueError("amount must be a positive integer (Rial)")
    inner = field("PR", "000000") + field("AM", str(amount)) + field("CU", "364") + field("PD", "1")
    body = field("RQ", inner)
    return (f"{len(body):04d}" + body).encode("ascii")


def split_fields(text: str) -> dict:
    out, i = {}, 0
    while i < len(text):
        tag, n = text[i:i + 2], int(text[i + 2:i + 5])
        if len(text) < i + 5 + n:
            raise ValueError("truncated field")
        out[tag] = text[i + 5:i + 5 + n]
        i += 5 + n
    return out


def parse(resp: bytes) -> dict:
    """Parse a reply frame. Raises ValueError for a malformed frame."""
    text = resp.decode("ascii")
    if not text[:4].isdigit() or int(text[:4]) != len(text) - 4:
        raise ValueError("length field does not match the received length")
    outer = split_fields(text[4:])
    inner = split_fields(outer["RS"])
    date, _, time = inner.get("TI", "").partition("-")
    return {
        "code": inner.get("RS"),
        "amount": int(inner["AM"]) if inner.get("AM", "").isdigit() else None,
        "date": date or None,
        "time": time or None,
        "rrn": inner.get("RN"),
        "trace": inner.get("TR"),
        "terminal": inner.get("TM"),
        "card_masked": inner.get("PN"),
        "fields": inner,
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
    return head + _recv_exact(sock, int(head))  # the length excludes the 4 digits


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
    out["raw_response"] = resp.decode("ascii", "replace")
    try:
        p = parse(resp)
    except (ValueError, KeyError):
        return out
    out.update({k: p[k] for k in ("date", "time", "rrn", "trace", "terminal", "card_masked", "amount")})
    code = p["code"]
    if code is None:
        return out
    if code == "00" and p["amount"] is not None and p["amount"] != amount:
        out["result_text"] = "amount in the reply differs from the request: " + UNKNOWN_TEXT
        return out
    if code == "00" or code in DEFINITE_FAIL:
        out.update(result_code=code, success=code == "00", result_text=CODES[code])
    return out
