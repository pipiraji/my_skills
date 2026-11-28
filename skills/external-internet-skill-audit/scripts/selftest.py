#!/usr/bin/env python3
"""Classifier evaluations. Run: python3 scripts/selftest.py

Each case is a representative line from an installed skill. The expected
verdict encodes the policy: only external-internet is actionable.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("scanner", HERE / "scan_skills.py")
scanner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(scanner)

# (line, expected verdict, expected actionable, extra allowed host)
CASES = [
    ("curl https://www.google.com/search?q=x", "external-internet", True, None),
    ('<link href="https://fonts.googleapis.com/css2?family=Geist" rel="stylesheet">',
     "external-internet", True, None),
    ("curl -H 'Authorization: Bearer $T' https://gmail.googleapis.com/v1/me",
     "external-internet", True, None),
    ("curl https://8.8.8.8/api", "external-internet", True, None),
    ("curl -fsS http://dagu.local:8080/api/v1/dags", "intranet-web", False, None),
    ("curl https://10.20.30.40:8080/api/v1/dags", "intranet-web", False, None),
    ("npm install --registry http://verdaccio:4873 my-pkg", "intranet-web", False, None),
    ("dagu context add staging --server https://dagu.internal/api/v1",
     "intranet-web", False, None),
    ("curl https://mycorp.co.kr/internal/api", "intranet-web", False, "mycorp.co.kr"),
    ("GET <url>/api/v1/health on the first candidate", "review", False, None),
    ("npm install -g @opencode/cli@2.1.4", "review", False, None),
    ("Official docs: https://docs.treasure.ai/products/workflows", "doc-url", False, None),
]


def main() -> int:
    failures = 0
    for line, verdict, actionable, allow in CASES:
        policy = scanner.load_policy(scanner.DEFAULT_POLICY, [allow] if allow else [])
        result = scanner.classify(line, policy)
        got = (result[1], result[3]) if result else ("none", False)
        expected = (verdict, actionable)
        ok = got == expected
        failures += 0 if ok else 1
        print(f"{'ok  ' if ok else 'FAIL'} {got[0]:18} {line[:72]}")
        if not ok:
            print(f"     expected {expected[0]:18}")
    print(f"\n{len(CASES) - failures}/{len(CASES)} evaluations passed")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
