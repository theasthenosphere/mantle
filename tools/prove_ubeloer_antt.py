#!/usr/bin/env python3
"""Compatibility entry point for prove_mantle_antt."""
import sys
if __package__:
    from . import prove_mantle_antt as _implementation
else:
    import prove_mantle_antt as _implementation
if __name__ == "__main__":
    raise SystemExit(_implementation.main())
sys.modules[__name__] = _implementation
