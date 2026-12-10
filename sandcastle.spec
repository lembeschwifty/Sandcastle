# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for the sandcastle onefile executable (ADR-014).
# Build:  pyinstaller sandcastle.spec            (from the repo root)
# Output: dist/sandcastle (dist/sandcastle.exe on Windows)
#
# The web assets and the sandbox shim are bundled as data; module code is
# found via the static import chain from the root launcher (a script inside
# the package cannot do relative imports when frozen).
a = Analysis(
    ["sandcastle_entry.py"],
    pathex=["."],
    binaries=[],
    datas=[
        ("sandcastle/resources/web", "sandcastle/resources/web"),
        ("sandcastle/resources/sitecustomize.py", "sandcastle/resources"),
    ],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="sandcastle",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,  # CLI tool; `sandcastle ui` prints its URL to stdout
)
