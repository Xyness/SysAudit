"""Prints every translatable string in the tool.

The parsing lives in sysaudit/catalogue.py, because the same read answers two
questions — what has to be translated, and what `sysaudit explain` should say —
and two implementations of it would eventually disagree.

    python3 scripts/extract_strings.py
    python3 scripts/extract_strings.py --count
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sysaudit.catalogue import strings  # noqa: E402


def collect() -> list[str]:
    return strings()


if __name__ == "__main__":
    found = collect()
    if "--count" in sys.argv:
        print(f"{len(found)} strings")
    else:
        for text in found:
            print(repr(text))
