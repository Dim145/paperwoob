#!/bin/sh
# Semgrep with the registry rules ("auto"), as run at each review pass.
#
# Two rules are excluded because they do not apply to paperwoob:
# - django-no-csrf-token looks for Django's {% csrf_token %} tag. paperwoob's
#   templates are Jinja2 and CSRF is enforced centrally for every
#   state-changing request (web/context.py csrf_guard, tests/test_web_auth.py).
# - python37-compatibility-importlib2 flags importlib.resources, missing from
#   Python 3.7 only; paperwoob requires Python 3.12 or later.
set -eu
cd "$(dirname "$0")/.."
exec semgrep scan --config auto --error \
  --exclude-rule python.django.security.django-no-csrf-token.django-no-csrf-token \
  --exclude-rule python.lang.compatibility.python37.python37-compatibility-importlib2 \
  "$@" src tests scripts .github Dockerfile
