#!/usr/bin/env python3
"""Write the ZAP automation plan of one baseline scan (scripts/zap-baseline.sh).

Usage: zap_plan.py NAME TARGET RULES_TSV [--session]
The plan (JSON, which ZAP reads as YAML) spiders TARGET by following links
only — no form is processed nor posted — waits for the passive rules, writes
NAME.json and NAME.html, and exits 1 on any alert of a rule not listed in
RULES_TSV. With --session, every request carries the cookie given in the
environment variable PW_SESSION_COOKIE (a throwaway administrator session of
the scanned container; the plan lives in the script's private directory).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def rules(path: Path) -> list[dict[str, object]]:
    result = []
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        rule_id, action, *_ = line.split("\t")
        if action == "IGNORE":
            result.append({"ruleId": int(rule_id), "newRisk": "False Positive"})
    return result


def main() -> int:
    name, target, rules_tsv = sys.argv[1:4]
    session = "--session" in sys.argv[4:]
    jobs: list[dict[str, object]] = []
    if session:
        jobs.append(
            {
                "type": "replacer",
                "parameters": {"deleteAllRules": True},
                "rules": [
                    {
                        "description": "administrator session",
                        "matchType": "req_header",
                        "matchString": "Cookie",
                        "matchRegex": False,
                        "replacementString": os.environ["PW_SESSION_COOKIE"],
                    }
                ],
            }
        )
    jobs += [
        {"type": "passiveScan-config", "parameters": {"scanOnlyInScope": True}},
        # Not applicable rules: their alerts become false positives, which the
        # exit status ignores (thresholds would warn about rules not loaded).
        {"type": "alertFilter", "alertFilters": rules(Path(rules_tsv))},
        {
            "type": "spider",
            "parameters": {
                "context": "paperwoob",
                "maxDuration": 2,
                "processForm": False,
                "postForm": False,
                "logoutAvoidance": True,
            },
        },
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}},
        {
            "type": "report",
            "parameters": {
                "template": "traditional-json",
                "reportDir": "/zap/wrk",
                "reportFile": f"{name}.json",
            },
        },
        {
            "type": "report",
            "parameters": {
                "template": "traditional-html",
                "reportDir": "/zap/wrk",
                "reportFile": f"{name}.html",
            },
        },
        {
            "type": "exitStatus",
            "parameters": {"errorLevel": "Informational", "warnLevel": "Informational"},
        },
    ]
    plan = {
        "env": {
            "contexts": [
                {
                    "name": "paperwoob",
                    "urls": [target],
                    "includePaths": [target.rstrip("/") + ".*"],
                }
            ],
            "parameters": {"failOnError": True, "failOnWarning": False},
        },
        "jobs": jobs,
    }
    print(json.dumps(plan, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
