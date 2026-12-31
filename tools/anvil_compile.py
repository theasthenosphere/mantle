#!/usr/bin/env python3
"""Anvil compile entry point for Mantle."""
if __package__:
    from .mantle_compile import main
else:
    from mantle_compile import main


if __name__ == "__main__":
    raise SystemExit(main())
