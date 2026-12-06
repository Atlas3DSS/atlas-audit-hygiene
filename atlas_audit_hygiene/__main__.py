# SPDX-License-Identifier: MIT
"""Module entrypoint for installed package usage (`python3 -I -B -m atlas_audit_hygiene`).

Note: `python3 -I` strips the current working directory from `sys.path`, so `-m atlas_audit_hygiene`
requires the package to be installed (and `-B` to prevent CPython from emitting `__init__.pyc` prior
to module execution). From an uninstalled checkout, invoke `python3 -I atlas_audit_hygiene/cli.py`
directly for zero `.pyc` emission.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from atlas_audit_hygiene.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
