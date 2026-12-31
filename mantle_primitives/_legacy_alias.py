"""Compatibility imports for the former package name."""

import importlib
import importlib.abc
import importlib.util
import sys

_OLD = "ubeloer_primitives"
_NEW = "mantle_primitives"


class _AliasLoader(importlib.abc.Loader):
    def __init__(self, canonical):
        self.canonical = canonical

    def create_module(self, spec):
        # A temporary module avoids overwriting the canonical module's spec.
        return None

    def exec_module(self, module):
        sys.modules[module.__name__] = importlib.import_module(self.canonical)

    def get_code(self, fullname):
        spec = importlib.util.find_spec(self.canonical)
        return spec.loader.get_code(self.canonical)

    def get_source(self, fullname):
        spec = importlib.util.find_spec(self.canonical)
        return spec.loader.get_source(self.canonical)


class _AliasFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if not fullname.startswith(_OLD + "."):
            return None
        canonical = _NEW + fullname[len(_OLD):]
        spec = importlib.util.find_spec(canonical)
        if spec is None:
            return None
        return importlib.util.spec_from_file_location(
            fullname, spec.origin, loader=_AliasLoader(canonical),
            submodule_search_locations=(
                list(spec.submodule_search_locations)
                if spec.submodule_search_locations is not None else None
            ),
        )


def install(package):
    sys.modules[_OLD] = package
    if not any(isinstance(finder, _AliasFinder) for finder in sys.meta_path):
        sys.meta_path.insert(0, _AliasFinder())
