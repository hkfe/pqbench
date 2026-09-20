"""pqbench — post-quantum TLS handshake benchmark harness."""
from __future__ import annotations

__version__ = "0.1.0"


class PqbenchError(Exception):
    """Base class for every exception raised by the pqbench package."""


__all__ = ["PqbenchError", "__version__"]
