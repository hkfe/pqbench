"""``python -m pqbench`` entry point (used verbatim by the sudo re-exec)."""
from __future__ import annotations

import sys

from pqbench.cli import main

if __name__ == "__main__":
    sys.exit(main())
