# Tested woob modules

paperwoob runs any woob module implementing `CapDocument` (63 in the
official repository for woob 3.7). Modules are scrapers: they break when a
website changes, and woob's maintainers fix them in the official repository,
which paperwoob updates automatically (signed, integrity-checked, with
rollback).

This page lists what the project has checked itself. "Installation" means:
downloaded from the official repository, signature verified, installed and
its parameters read in a confined worker in the hardened image. "Real
account" means a synchronisation of a real customer account into Paperless,
done by a person who owns one (automated tests never connect to a real
website).

| Module | Service | Installation | Real account | Notes |
|---|---|---|---|---|
| `bouygues` | Bouygues Telecom (bills) | ✔ woob 3.7, 2026-11-30 | ✘ 2026-12-01: fails after the verification code (`HTTPNotFound`) | The website moved its login callback; woob fixed the module on 2026-11-08 but has not published it yet: the daily check installs it once published (update policy `auto`). Needs `python-jose` for reading a token's claims: paperwoob provides a minimal, verification-free replacement in the workers only (see [woob notes](woob-notes.md)). |
| `payfit` | PayFit (payslips) | ✔ woob 3.7, 2026-11-30 | ✘ 2026-12-01: login refused (`ClientError: HTTP 403`) | PayFit closed the API the module uses (every endpoint answers 403): the module has to be rewritten by woob. |
| `scaleway` | Scaleway (invoices) | ✔ woob 3.7, 2026-12-01 | ✘ 2026-12-01: `TypeError` | The module fails on invoices without a due date, which Scaleway's API returns for some invoices: to be fixed by woob. |
| `ameli` | Assurance Maladie (statements) | ✔ woob 3.7, 2026-11-30 | — | Installs `franceconnect` with it. |

## Reporting a module

- **A module stopped working after a website change**: open the account
  page, run the **diagnostic** to capture the exchanges (read the warning:
  the archive contains personal data), and use **Prepare a bug report for
  woob**, which keeps only the module's code locations, never messages nor
  data. Report it to woob, whose maintainers fix the modules.
- **A module works for you**: tell us (issue template "broken module" covers
  both), so that this table grows.
- **Python dependencies**: the image ships what common document modules
  need. A module refused for a missing library is reported on its page; open
  an issue with its name.
