# Mellat and Parsian PC-POS (experimental, purchase only)

Reverse-engineered from real terminals. Not vendor documentation; not affiliated with Bank Mellat, Parsian or PEC.
**Only the purchase request is implemented.** Corrections and hardware reports are very welcome.
خلاصه‌ی فارسی در انتهاست.

## What was verified on real terminals
| | Mellat | Parsian |
|---|---|---|
| Purchase request accepted | ✅ | ✅ |
| Successful sale (`00`) | ✅ | ✅ |
| Customer cancelled on the terminal | ✅ code `FU` | ✅ code `99` |
| Any other result code (declined, wrong PIN, insufficient funds…) | ❌ never observed | ❌ never observed |
| Bill payment, top-up, inquiry, reversal | ❌ not implemented / unknown | ❌ not implemented / unknown |

Because only these codes were seen, the drivers treat **every other code as UNKNOWN** (no `result_code` in the result): check the terminal receipt and do not charge again. If you observe other codes, please open a hardware report.

## Safety model (same as the Saman driver)
* A failed connect raises `OSError`: nothing was sent.
* After the request is sent, the result is certain only for a parsed reply with code `00` (success) or the known cancel code. A lost connection, timeout, malformed reply, bad CRC (Mellat), unseen code, or an amount in the reply different from the request gives **no `result_code`** and `success=False`: it is UNKNOWN.
* There is no message authentication in these protocols (Mellat only has a CRC). Keep terminals on a trusted local network.

## Mellat — binary TLV
```
frame  = 4 ASCII digits (total length incl. these 4) + TLV fields + CRC16/ARC(TLV part), little-endian
TLV    = 1 byte tag, 1 byte length, value
```
Request fields (tags A0, A1, A2, A4, B6, B9 are fixed client-identification bytes copied from a working client; their meaning is not known):

| Tag | Value |
|---|---|
| `A0` | `.NET` |
| `A1` | `01 05 00` |
| `A2` | `01` |
| `A4` | `1` |
| `B0` | amount in Rial, packed BCD (leading `0` added if the digit count is odd) |
| `B6`, `B9` | one space |

Reply fields seen: `C0` result code (ASCII), `B0` amount (BCD), `C3` date, `C4` time, `C5` last 4 card digits (BCD), `C6` card BIN (BCD), `BA` message text, and a few more (`C1`, `C2`, `C7`, `C8`) whose meaning is only guessed (the library returns them as `*_guess`). Compare them with the printed receipt before relying on them.

## Parsian — nested ASCII fields
```
frame  = 4 digits (length of the rest) + outer field
field  = 2-letter tag + 3-digit length + value        (fields nest)
```
Request for 50,000 Rial (synthetic example):
```
0040RQ035PR006000000AM00550000CU003364PD0011
      RQ035 { PR 6:"000000"  AM 5:"50000"  CU 3:"364"  PD 1:"1" }
```
Reply: outer `RS`, inside it `RS` = result code, `AM` amount, `TI` `YYYYMMDD-HHMMSS`, `RN` reference number, `TR` trace, `TM` terminal id, `PN` masked card. Other fields (`AF`, `AS`, `SR`…) have unknown meaning.

## Usage
```python
from saman_pcpos import mellat, parsian

r = mellat.purchase("192.168.1.60", 1024, 50000)    # default port seen: 1024
r = parsian.purchase("192.168.1.61", 8080, 50000)   # default port seen: 8080
if r["success"]:
    print("paid", r["amount"])
elif "result_code" in r:
    print("not paid:", r["result_text"])
else:
    print("UNKNOWN - check the receipt, do NOT charge again")
```
Ports depend on how the terminal was set up; ask your PSP/bank.

---
## خلاصه‌ی فارسی
* فقط **خرید** پیاده شده است. موفق (`00`) و انصراف کاربر روی دستگاه (مللت `FU`، پارسیان `99`) روی دستگاه واقعی دیده شده‌اند؛ کد دیگری هرگز دیده نشده.
* هر کد دیگری، قطع اتصال، پاسخ ناخوانا، CRC غلط (مللت) یا مبلغ متفاوت در پاسخ **«نامشخص»** حساب می‌شود: رسید دستگاه را ببینید و دوباره کارت نکشید.
* این پروتکل‌ها امضای امنیتی ندارند؛ دستگاه را فقط در شبکه‌ی داخلی مطمئن نگه دارید.
