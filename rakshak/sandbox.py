"""Open a suspicious file inside Windows Sandbox: a disposable virtual machine with no network."""

from __future__ import annotations

import os
import shutil
import sys
import uuid
from pathlib import Path
from xml.sax.saxutils import escape  # nosec B406


class SandboxError(RuntimeError):
    """The sandbox cannot be used."""


def available() -> bool:
    return sys.platform == "win32" and \
        Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsSandbox.exe").exists()


def prepare(staging_root: Path, name: str, content: bytes) -> Path:
    """Copy only this file into a fresh folder and describe a locked-down sandbox for it."""
    folder = staging_root / uuid.uuid4().hex
    (folder / "sample").mkdir(parents=True)
    safe = "".join(c for c in Path(name).name if c.isalnum() or c in " ._-")[:120] or "sample.bin"
    (folder / "sample" / safe).write_bytes(content)
    config = folder / "analyse.wsb"
    config.write_text(f"""<Configuration>
  <Networking>Disable</Networking>
  <VGpu>Disable</VGpu>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escape(str(folder / "sample"))}</HostFolder>
      <SandboxFolder>C:\\Sample</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand><Command>explorer.exe C:\\Sample</Command></LogonCommand>
</Configuration>
""", encoding="utf-8")
    return config


def launch(config: Path) -> None:
    if not available():
        raise SandboxError("Windows Sandbox is not enabled. Turn it on under 'Turn Windows "
                           "features on or off' (Windows Pro, Enterprise or Education).")
    os.startfile(config)  # type: ignore[attr-defined]  # noqa: S606  # nosec B606


def clean(staging_root: Path) -> None:
    shutil.rmtree(staging_root, ignore_errors=True)
