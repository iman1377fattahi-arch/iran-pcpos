# iran-pcpos (Python)

*(formerly `saman-pcpos`; GitHub redirects the old address)*

> **Terminals:** SEP (Saman) is the full, tested driver. **Mellat** and **Parsian** (PEC) are small *experimental, purchase-only* drivers — see [`docs/MELLAT_PARSIAN.md`](docs/MELLAT_PARSIAN.md). / سامان: درایور کامل؛ مللت و پارسیان: آزمایشی و فقط خرید.

**EN** — A small, dependency-free Python driver for the **SEP (Saman Electronic Payment) PC-POS protocol (SSP1126)**: card purchase, connection test, authorized operations, mobile top-up, MCI (Hamrah-e Aval) bill inquiry/payment, and utility-bill payment by *bill ID + payment ID* — plus a helper to validate Iranian bill IDs and read the 26-digit bill barcode.

**FA** — درایور ساده و بدون وابستگی پایتون برای **پروتکل PC-POS سامان کیش (SEP، نسخه‌ی SSP1126)**: خرید با کارت، آزمایش اتصال، فهرست عملیات مجاز، شارژ موبایل، استعلام و پرداخت قبض همراه اول، و پرداخت قبض با شناسه‌ی قبض و شناسه‌ی پرداخت؛ به‌علاوه‌ی ابزار بررسی شناسه‌ی قبض و خواندن بارکد ۲۶ رقمی.

> ⚠️ **Unofficial / غیررسمی.** This is based on a community, reverse-engineered description of the protocol and on experiments with a real terminal. It is **not** vendor documentation and is **not affiliated** with Saman Bank, SEP, Bank Mellat, Parsian or PEC. It moves real money: read [Safety](#safety--ایمنی) and test with small amounts. No warranty (see `LICENSE`).
> این پروژه بر پایه‌ی توضیح مهندسی‌معکوس‌شده‌ی جامعه و آزمایش روی یک دستگاه واقعی نوشته شده و مستند رسمی شرکت نیست. با پول واقعی کار می‌کند؛ ابتدا بخش ایمنی را بخوانید و با مبلغ کم امتحان کنید.

## Requirements / نیازها
* Python 3.8+, **no third-party packages** (DES for the message MAC is implemented in the file).
* The terminal must be on the same network and have its PC-POS/TCP mode enabled (default port **1197**). Ask your PSP/bank to enable it and to enable the operations you need (see `ops` below).

## Install / نصب
```bash
pip install git+https://github.com/iman1377fattahi-arch/iran-pcpos
```
or just copy `src/iran_pcpos/` into your project.

## Quick start / شروع سریع
```bash
iran-pcpos test 192.168.1.50 1197   # connection test (no money, no card)   [or: python -m iran_pcpos test ...]
iran-pcpos ops  192.168.1.50 1197   # which operations this terminal allows (no money)
```

```python
from iran_pcpos import saman

# 50,000 Rial purchase. The customer swipes the card on the terminal.
r = saman.purchase("192.168.1.50", 1197, 50000)
if r.get("result_code") == "00" and r["success"]:
    print("paid", r["amount"], "RRN", r["rrn"])
elif "result_code" in r:
    print("definitely NOT paid:", r["result_text"])
else:
    print("UNKNOWN - check the terminal receipt, do NOT charge again:", r["result_text"])

# Utility bill by bill ID + payment ID (see iran_pcpos.bill_ids to validate them first)
saman.service("192.168.1.50", 1197, "bill_pay", "", bill_id="...", pay_id="...")

# Mobile top-up, MCI bill inquiry / payment (by phone number)
saman.service("192.168.1.50", 1197, "topup", "09120000000")
saman.service("192.168.1.50", 1197, "mci_inquiry", "09120000000", bill_type=1)  # 1 mid-term, 2 final
saman.service("192.168.1.50", 1197, "mci_pay", "09120000000", bill_type=1)
```
Amounts are in **Rial**. All calls block until the customer finishes on the terminal (default timeout 100 s).

```python
from iran_pcpos import bill_ids
bill_ids.validate(bill_id, pay_id)   # -> {'bill','pay','amount','kind'} or None (checks both check digits)
bill_ids.from_barcode("26 digits")   # same, from the bill barcode
```

## What was verified on real hardware / آنچه روی دستگاه واقعی امتحان شد
One SEP terminal (SSP1126 firmware 10.x). See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the details.

| Operation | Status |
|---|---|
| Connection test `410000` | ✅ works |
| Authorized operations `390000` | ✅ works |
| Card purchase `000000` | ✅ works (success path, amount echoed) |
| MCI bill inquiry / pay `170000` | ✅ works |
| Mobile top-up `370000` | ⚠️ request accepted and card prompt shown; the success path was **not** observed (cancelled on the device) |
| Bill by IDs `400000` | ⚠️ implemented from the protocol table; **not verified** on a real terminal |

If you try the ⚠️ operations, please open an issue with what you saw (mask card numbers and personal data).

## Mellat and Parsian (experimental, purchase only) / مللت و پارسیان (آزمایشی)
```python
from iran_pcpos import mellat, parsian
r = mellat.purchase("192.168.1.60", 1024, 50000)    # Rial
r = parsian.purchase("192.168.1.61", 8080, 50000)
# same rules as Saman: no r["result_code"] => UNKNOWN, check the receipt, never retry blindly
```
Verified on real terminals: a successful sale and a customer cancel. Every other result code was never observed and is reported as **unknown**. Details: [`docs/MELLAT_PARSIAN.md`](docs/MELLAT_PARSIAN.md).

## Tests / آزمون
```bash
python -m unittest discover -s tests -v
```
The tests use an in-process **fake terminal**: no hardware, no money. They also run the DES standard test vector.

## Safety / ایمنی
* **Never retry a payment whose result is unknown.** The driver returns a `result_code` only when the outcome is certain (`00` success, or a code from the definite-failure list). If the connection drops, the message has a bad MAC, or the terminal ends without a clear result, there is **no** `result_code`: have a human check the terminal receipt before charging again.
* Show the amount to the cashier **before** sending, and compare it with what the terminal displays.
* Frame logging is **off** by default (`LOG_PATH = None`); frames can contain card data. Use `--log file` only for debugging and delete the file afterwards.
* The MAC key in the source is a protocol constant from the public community description, not a secret you must protect — but do not expose a terminal's TCP port to the internet.
* Do not put terminal IPs, terminal IDs, card numbers or customer data in issues or pull requests.

## Credits / منابع
* Protocol description: [vhidvz/saman-payment-pos](https://github.com/vhidvz/saman-payment-pos) (MIT) — see `NOTICE`.
* Real-terminal verification and the extra operations (bill by IDs, MCI, top-up) were worked out and tested for an office accounting system.

## Contributing and security
Hardware reports are the most useful contribution: see [`CONTRIBUTING.md`](CONTRIBUTING.md). Security problems: [`SECURITY.md`](SECURITY.md) (private report or info@imanpaydar.ir).

## License
MIT — see `LICENSE`.
