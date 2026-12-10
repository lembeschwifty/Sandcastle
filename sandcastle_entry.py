"""PyInstaller entry point for the sandcastle executable (ADR-014).

A script inside the package cannot use relative imports when frozen, so
the spec builds from this root launcher with an absolute import. Running
from source, `python -m sandcastle` does the same via sandcastle/__main__.py.
"""
import sys

from sandcastle.cli import main

if __name__ == "__main__":
    sys.exit(main())
