# SPDX-License-Identifier: MIT
"""Module entrypoint for `python3 -I -B -m atlas_audit_hygiene`."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from atlas_audit_hygiene.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
