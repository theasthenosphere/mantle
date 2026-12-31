#!/usr/bin/env python3
"""Compatibility entry point for mantle_build."""
import sys

if __package__:
    from . import mantle_build as _implementation
else:
    import mantle_build as _implementation

if __name__ == "__main__":
    raise SystemExit(_implementation.main())

sys.modules[__name__] = _implementation
