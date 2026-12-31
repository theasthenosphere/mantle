#!/usr/bin/env python3
"""Anvil build entry point for Mantle."""
if __package__:
    from .mantle_build import main
else:
    from mantle_build import main


if __name__ == "__main__":
    raise SystemExit(main())
