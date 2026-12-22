# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for a portable onedir pi-forensics build.

Build:
  cd E:\\取证智能体\\pi-forensics
  pyinstaller --noconfirm packaging/pi_forensics.spec

Output:
  dist/pi-forensics/pi-forensics.exe
  dist/pi-forensics/tasks/          (created at runtime)
"""

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent

a = Analysis(
    [str(ROOT / "packaging" / "pi_forensics_launcher.py")],
    pathex=[str(ROOT), str(ROOT / "ctl"), str(ROOT / "tools")],
    binaries=[],
    datas=[
        (str(ROOT / "gui" / "index.html"), "gui"),
        (str(ROOT / "ctl"), "ctl"),
        (str(ROOT / "config"), "config"),
        (str(ROOT / ".agents"), ".agents"),
        (str(ROOT / "sandbox"), "sandbox"),
        (str(ROOT / "tools" / "disk.py"), "tools"),
        (str(ROOT / "tools" / "mft_query.py"), "tools"),
        (str(ROOT / "tools" / "cache_extract.py"), "tools"),
        (str(ROOT / "tools" / "exam_platform.py"), "tools"),
        (str(ROOT / "tools" / "lcbackend.py"), "tools"),
        (str(ROOT / "tools" / "pybackend.py"), "tools"),
        (str(ROOT / "tools" / "mcp_server.py"), "tools"),
        (str(ROOT / "tools" / "toolbox.json"), "tools"),
        (str(ROOT / "tools" / "tool_matrix.md"), "tools"),
        (str(ROOT / "tools" / "tool_interface_matrix.md"), "tools"),
    ],
    hiddenimports=["requests", "Crypto", "Crypto.Cipher.AES", "yaml"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "pandas", "IPython"],
    noarchive=False,
)

pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="pi-forensics",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="pi-forensics",
)
