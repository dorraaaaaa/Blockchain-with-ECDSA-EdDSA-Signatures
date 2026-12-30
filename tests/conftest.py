"""Test environment setup.

The package is installed from pyproject.toml in normal use. The src and root
entries keep direct checkout execution and legacy top-level imports working.
"""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
for path in (ROOT, SRC):
    if path not in sys.path:
        sys.path.insert(0, path)