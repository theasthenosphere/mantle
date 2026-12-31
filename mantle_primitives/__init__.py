"""Mantle compiler and native libraries.

The historical ubeloer_primitives name remains importable for existing clients.
"""

import importlib
import sys

if __name__ == "ubeloer_primitives":
    # The legacy directory is a symlink to this package. Always execute the
    # implementation under its canonical name, even when the old name is first.
    sys.modules[__name__] = importlib.import_module("mantle_primitives")
else:
    from ._legacy_alias import install as _install_legacy_alias

    _install_legacy_alias(sys.modules[__name__])
