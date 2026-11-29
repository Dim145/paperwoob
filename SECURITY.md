# Security policy

paperwoob stores credentials to sensitive accounts and handles personal
documents. Security reports are taken seriously and handled with priority.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/Dim145/paperwoob/security/advisories/new).

Please include:

- the affected version or commit;
- a description of the issue and its impact;
- steps to reproduce, ideally with a minimal proof of concept;
- whether you want to be credited, and under which name.

Never include real credentials, session cookies, documents or any personal
data in a report. Use generated test values.

## What to expect

- Acknowledgement within 7 days.
- A first assessment (severity, affected versions) within 14 days.
- Fixes are released as patch versions and published as
  [GitHub security advisories](https://github.com/Dim145/paperwoob/security/advisories),
  with credit to the reporter unless they prefer otherwise.

## Supported versions

Until 1.0.0, only the latest release receives security fixes. After 1.0.0,
the latest minor version is supported.

## Scope

In scope: the paperwoob code, its container image, its default configuration
and the documented deployment examples.

Out of scope (see [docs/threat-model.md](docs/threat-model.md)): an attacker
who is root on the host or has access to the Docker socket, vulnerabilities of
Paperless-ngx itself, and bugs in woob or its modules (please report those to
the [woob project](https://gitlab.com/woob/woob/-/issues); we will gladly help
coordinate when paperwoob users are affected).
