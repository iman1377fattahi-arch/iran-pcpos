# Changelog

## 0.3.0 — renamed to iran-pcpos
* The project, package and command are now **iran-pcpos** (`iran_pcpos`), because it covers Saman, Mellat and Parsian. Update imports: `from iran_pcpos import saman, mellat, parsian, bill_ids`; the Saman driver module is now `iran_pcpos.saman` (was the package top level / `driver.py`).
* `iran-pcpos saman test|ops <ip> [port]` also accepted by the command line.

## 0.2.0
* Experimental **Mellat** (binary TLV + CRC16) and **Parsian** (ASCII nested fields) purchase-only drivers with the same "unknown outcome" safety rules; protocol notes in `docs/MELLAT_PARSIAN.md`.
* Verified on real terminals: successful sale and customer cancel only; every other result code is reported as unknown.
* 17 new tests with a fake terminal (33 in total).

## 0.1.0 — first public release
* SEP (Saman) SSP1126 PC-POS driver: purchase, connection test, authorized operations, mobile top-up, MCI bill inquiry/payment, utility bill by bill ID + payment ID.
* Safe result model: a `result_code` is returned only when the outcome is certain; everything else is "unknown".
* `bill_ids`: bill / payment ID validation, amount and bill-type extraction, 26-digit barcode parsing.
* Pure-Python DES (message MAC), no dependencies; frame logging off by default.
* Tests with an in-process fake terminal; protocol notes in `docs/PROTOCOL.md`.
* Verified on one real terminal: connection test, authorized operations, purchase, MCI inquiry/pay. Top-up success and bill by IDs are **not** verified.
