# SEP SSP1126 PC-POS protocol notes (unofficial)

Community knowledge + experiments on a real terminal. (Mellat and Parsian: see MELLAT_PARSIAN.md.) Not vendor documentation. Corrections welcome.
خلاصه‌ی فارسی در انتهای این فایل است.

## Transport and framing
* TCP, default port **1197**, the terminal is the server.
* **Request** (PC → terminal): a bare ISO-8583-like message, no length prefix, no header. MTI `0300`.
* **Response** (terminal → PC): `2-byte big-endian length` + `5-byte header 60 00 00 00 00` + message. The length counts the header and the message.
* Message = `03 00` + 8-byte bitmap (+ 8 more bytes if bit 1 is set) + fields in order.
* Numeric fields (`n`) are packed BCD, left zero-padded to their length. Text fields (`a`) are ASCII/cp1256 (fixed fields right-padded with spaces). Variable fields carry a length prefix: 1 byte BCD (2 digits) or 2 bytes BCD (4 digits, "999" fields).
* **DE64 (MAC):** last block of **DES-CBC**, IV = 0, over the whole message *without* DE64, zero-padded to 8 bytes, key `23ABE182CAB5647D` (a protocol constant, public in the community description). Responses carry a MAC too; reject frames whose MAC does not match.

## Fields used
| DE | Meaning |
|---|---|
| 3 | Processing code (operation) |
| 4 | Amount in Rial, 12 digits |
| 6 | Amount echoed by the terminal in results |
| 12 / 13 | Time `HHMMSS` / date `MMDD` |
| 25 | `14` |
| 37 | RRN (reference number) in results |
| 38 | Trace / approval code in results |
| 39 | Response code |
| 41 | Terminal ID (returned by the terminal) |
| 46 | `300` for purchase; `100` inquiry / `200` pay for MCI and bills |
| 48 | Operation flags in the authorized-operations reply |
| 49 | Currency `364` |
| 57 | Component version `1.4.3.0` in requests; terminal firmware in the reply |
| 60 / 61 | Operation parameters (see below) |
| 62 | Masked card in results |
| 63 | **Must be absent** in a purchase (filling it makes it an "identified purchase") |
| 64 | MAC |

## Conversation (card transaction)
```
PC  -> request (e.g. purchase, DE3=000000)
POS -> 39=15                      accepted, waiting for the customer
POS -> DE3 ends with 003          card was read (middle step)
PC  -> ACK  (DE3=000004)
POS -> DE3=000008, 39=<result>    the result (00 = approved)
PC  -> ACK  (DE3=000004)
POS -> 39=17                      transaction finished
PC  -> Dispose (DE3=000001) and close
```
Non-card operations (connection test, authorized operations) skip the card step.

## Operations
| DE3 | Operation | Notes | Status |
|---|---|---|---|
| `000000` | Purchase | DE4 amount, DE46=`300`, DE49=`364`, DE57=`1.4.3.0`, no DE63 | verified |
| `410000` | Connection test | DE49=`364`; finishes with 39=`17` | verified |
| `390000` | Authorized operations | reply DE3=`390001`; DE48 = `*`-separated flags: balance, bill, report, mci_bill, pin_charge, purchase, topup, tci_bill, payment_service | verified |
| `170000` | MCI bill | DE46=`100` inquiry / `200` pay; DE60 = mobile number; DE61 = `1` mid-term / `2` final | verified |
| `370000` | Mobile top-up | DE60 = mobile number | request accepted; success not observed |
| `400000` | Bill by IDs | DE46=`200`; DE60 = bill ID; DE61 = payment ID (no leading zeros) | **not verified** |

The inquiry amount may come back with thousands separators (e.g. `955,000`): strip commas before parsing.

## Response codes (DE39)
`00` approved · `01` card removed · `02` amount below minimum · `04` invalid data · `07` operation not allowed · `09` invalid terminal · `12` invalid transaction · `30` format error · `33` card expired · `38`/`69`/`75` too many wrong PINs · `51` insufficient funds · `55` wrong PIN · `57`/`58` not permitted · `61` over limit · `71` invalid terminal · `78` card inactive · `79` invalid amount · `96` unspecified · `97` no connection to the center · `98` cancelled on the device · `99` card not swiped in time · `15` in progress · `17` finished.

**Definite failures** (no money moved): `01 02 04 07 09 12 30 33 38 51 55 57 58 61 69 71 75 78 79 98 99`. Any other non-`00` code, a lost connection, a bad MAC or a missing final `17` after `00` must be treated as **unknown**.

## Bill IDs (public Iranian scheme)
See `src/saman_pcpos/bill_ids.py`. Weights 2..7 repeated from the right, modulo 11 (remainder 0/1 → 0, else 11 − remainder). Payment ID: 2nd-to-last digit checks `pay[:-2]`, last digit checks `bill + pay[:-1]`. Amount (Rial) = `pay[:-5] × 1000`. Bill type = 2nd-to-last digit of the bill ID. Barcode = 26 digits (bill ID padded to 13 + payment ID padded to 13).

---
## خلاصه‌ی فارسی
* ارتباط TCP روی پورت ۱۱۹۷؛ درخواست یک پیام ISO-8583 خام (MTI ‏0300) است و پاسخ با ۲ بایت طول و سرآیند `60 00 00 00 00` می‌آید.
* امضای پیام (DE64) آخرین بلوک DES-CBC با کلید ثابت پروتکل است؛ پاسخی که امضایش درست نیست رد شود.
* ترتیب گفتگو: درخواست ← `39=15` ← مرحله‌ی کارت (`…003`) و تأیید ← نتیجه (`000008`) و تأیید ← `39=17` ← بستن اتصال.
* کد پردازش‌ها: خرید `000000`، آزمایش اتصال `410000`، عملیات مجاز `390000`، قبض همراه اول `170000`، شارژ `370000`، قبض با شناسه‌ها `400000`.
* **اگر نتیجه معلوم نیست، دوباره کارت نکشید**؛ اول رسید دستگاه را ببینید.
