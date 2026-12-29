#!/usr/bin/env python3
"""Build the scenario, run the reference solution, check it, then run the tests.

    python run_all.py

Works offline. Needs only Python 3.8+ and git on the PATH.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

STEPS = [
    ("1/4  Build the synthetic evidence", [sys.executable, "lab/build_scenario.py", "--out", "build"]),
    ("2/4  Run the reference solution", [sys.executable, "solution/analyze.py"]),
    ("3/4  Check the findings against the acceptance criteria", [sys.executable, "checks/verify.py"]),
    ("4/4  Run the test suite", [sys.executable, "-m", "unittest", "discover", "-s", "tests"]),
]


def main() -> int:
    for title, command in STEPS:
        print("\n== %s ==" % title, flush=True)
        if subprocess.run(command, cwd=str(ROOT)).returncode != 0:
            print("\nFAILED at: %s" % title)
            return 1
    print("\nAll steps passed. Read build/report.md, or docs/reference_report.md for the committed copy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
