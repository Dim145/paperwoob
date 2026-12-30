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
| `bouygues` | Bouygues Telecom (bills) | ✔ woob 3.7, 2026-11-30 | ✘ 2026-12-01: fails after the verification code (`HTTPNotFound`) | The website moved its login callback; woob fixed the module on 2026-11-08 but has not published it yet. The fixed version is in the [additional store](#additional-store), not tried with a real account yet. Needs `python-jose` for reading a token's claims: paperwoob provides a minimal, verification-free replacement in the workers only (see [woob notes](woob-notes.md)). |
| `payfit` | PayFit (payslips) | ✔ woob 3.7, 2026-11-30 | ✔ 2026-12-30, version of the [additional store](#additional-store): every payslip, then a second run without any question. ✘ official version: login refused (`ClientError: HTTP 403`) | PayFit replaced its login and closed the API the official module uses. The additional store has a rewritten module: password, then a code entered in the interactive login. Checked with one employer and the code of an authentication application; codes by e-mail or SMS and several employers are only tested against a simulated website. Google or company logins are not supported. |
| `scaleway` | Scaleway (invoices) | ✔ woob 3.7, 2026-12-01 | ✔ 2026-12-30, version of the [additional store](#additional-store). ✘ official version: `TypeError` | The official module fails on invoices without a due date, which Scaleway's API returns for some invoices, and reads only the first page. The additional store has a patched version. |
| `ameli` | Assurance Maladie (statements) | ✔ woob 3.7, 2026-11-30 | — | Installs `franceconnect` with it. |

## Additional store

[paperwoob-modules](https://github.com/Dim145/paperwoob-modules) is a small
signed store kept by paperwoob's maintainer, for modules fixed in woob's git
but not published in its official store, or patched while waiting for woob. It
is optional and never added by default:

1. set `PAPERWOOB_ALLOW_CUSTOM_REPOSITORIES=true` and restart paperwoob;
2. in **woob modules > Repositories**, add
   `https://dim145.github.io/paperwoob-modules/` with a priority above 0, for
   example 10;
3. confirm only if paperwoob shows this fingerprint:
   `11f07768431786c3287c5ec3f707223c115320d64cfb001bc096a5fb0f3b28f5`.

While a module is in that store, its version is used even if the official one
is newer; it leaves the store once woob publishes the same files.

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
