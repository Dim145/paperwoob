## What and why

<!-- What does this change do, and which spec requirements does it address (EF-, WM-, ES-, CT-…)? -->

## Security checklist

- [ ] No `ES-*` / `CT-*` requirement is weakened (or the trade-off is documented and disabled by default).
- [ ] No secret, credential or personal data in code, tests, fixtures or logs.
- [ ] External data (websites, modules, repositories, Paperless) is treated as untrusted.
- [ ] New runtime dependencies are justified in the commit message.

## Tests

- [ ] Tests added or updated; `uv run pytest`, `ruff`, `mypy` pass locally.
- [ ] `CHANGELOG.md` and documentation updated.
