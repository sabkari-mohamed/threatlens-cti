"""Pytest config: make ``modules``/``ml`` and test-local helpers importable."""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)

for _p in (_ROOT, _HERE):  # project root for modules/ml; tests dir for _fakes
    if _p not in sys.path:
        sys.path.insert(0, _p)
