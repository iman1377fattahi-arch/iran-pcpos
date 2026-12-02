# Security policy / سیاست امنیتی

This project talks to payment terminals, so security and safety reports matter.
این پروژه با کارتخوان کار می‌کند؛ گزارش مشکل امنیتی و ایمنی برای ما مهم است.

## Reporting a vulnerability / گزارش مشکل امنیتی
Please **do not** open a public issue for a security problem. Report it privately:

* GitHub: **Security → Report a vulnerability** on this repository, or
* e-mail: **info@imanpaydar.ir** (subject: `saman-pcpos security`)

Include what you found, how to reproduce it (use the fake terminal in `tests/` if you can), and the version. Please never include real card numbers, terminal IDs, IP addresses or customer data.
We will reply as soon as we can and credit you in the changelog if you wish.

لطفاً مشکل امنیتی را در بخش عمومی «Issues» ننویسید؛ از «Report a vulnerability» همین مخزن یا ایمیل بالا بفرستید و هیچ‌وقت شماره‌ی کارت، شماره‌ی ترمینال، IP یا اطلاعات مشتری در گزارش نگذارید.

## Supported versions
Only the latest release receives fixes.

## Scope notes
* The MAC key in the source is a public protocol constant, not a secret. Reports about it are not vulnerabilities.
* Never expose a terminal's TCP port (1197) to the internet; keep it on a trusted local network.
