# Contributing / مشارکت

Thanks for helping! The most valuable contribution is **a hardware report**: which terminal model and firmware you tried, which operation, and what happened.

## Reporting what you tried
Use the "Hardware report" issue template. Include:
* terminal model and firmware version (e.g. SSP1126 / 10.x),
* the operation (purchase, top-up, bill by IDs, MCI…),
* what you expected and what the terminal returned (`result_code`, `result_text`),
* the frame log only if needed (`python -m saman_pcpos test <ip> --log frames.log`) **after removing** any card data.

**Never post:** card numbers, terminal IDs, IP addresses, customer names or phone numbers, bill IDs of real customers. Use made-up values (see `bill_ids.make_pair`).

## Code changes
* Python 3.8+, **no third-party dependencies** in the package.
* Run the tests (they use an in-process fake terminal; no hardware, no money):
  ```bash
  python -m unittest discover -s tests -v
  ```
* Add a test for every behavior change, especially for the **unknown outcome** rules: a payment must never be reported as failed or succeeded unless the terminal said so clearly.
* Keep the safety rules in the README: never retry an unknown result; logging stays off by default.
* One topic per pull request, with a short description of how you verified it.

## Protocol notes
Corrections to `docs/PROTOCOL.md` are welcome. Please say whether a statement was **verified on a real terminal** or is from documentation.
