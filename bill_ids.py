"""Iranian utility-bill identifiers (شناسه قبض / شناسه پرداخت): check digits, amount and barcode.

Pure Python, no dependencies. The rules are the public bill-ID scheme used by Iranian banks:

* Both numbers end with check digits computed with weights 2..7 repeated from the right, modulo 11
  (remainder 0 or 1 gives digit 0, otherwise 11 - remainder).
* Payment ID: the second to last digit checks the payment ID without its last two digits;
  the last digit checks  bill_id + payment_id[:-1].
* The amount in Rials is the payment ID without its last 5 digits, times 1000.
* The bill type is the second to last digit of the bill ID (1 water, 2 electricity, 3 gas,
  4 landline, 5 mobile, 6/7 municipality, 9 traffic fine).
* A bill barcode holds 26 digits: the bill ID padded with zeros to 13 digits, then the payment ID padded to 13.
"""

KINDS = {1: "water", 2: "electricity", 3: "gas", 4: "landline", 5: "mobile", 6: "municipality", 7: "municipality", 9: "traffic fine"}


def check_digit(digits: str) -> int:
    total, weight = 0, 2
    for ch in reversed(digits):
        total += int(ch) * weight
        weight = 2 if weight >= 7 else weight + 1
    r = total % 11
    return 11 - r if r > 1 else 0


def validate(bill_id, pay_id):
    """Return a dict {bill, pay, amount (rial), kind} for a valid pair, otherwise None."""
    bill, pay = str(bill_id).lstrip("0"), str(pay_id).lstrip("0")
    if not all(v.isascii() and v.isdigit() and 6 <= len(v) <= 13 for v in (bill, pay)) or bill == pay:
        return None
    if check_digit(pay[:-2]) != int(pay[-2]) or check_digit(bill + pay[:-1]) != int(pay[-1]):
        return None
    return {"bill": bill, "pay": pay, "amount": int(pay[:-5] or 0) * 1000, "kind": KINDS.get(int(bill[-2]), "")}


def from_barcode(text: str):
    """26-digit bill barcode -> same dict as validate(), or None."""
    digits = "".join(c for c in (text or "") if c.isdigit())
    return validate(digits[:13], digits[13:]) if len(digits) == 26 else None


def make_pair(bill_body: str, kind: int, amount_thousands: int, period: str = "510"):
    """Build a valid (bill_id, pay_id) pair. Only for tests and demos."""
    bill = bill_body + str(kind)
    bill += str(check_digit(bill))
    pay = str(amount_thousands) + period
    d1 = check_digit(pay)
    pay += str(d1)
    pay += str(check_digit(bill + pay))
    return bill, pay
