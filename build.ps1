# Builds dist\RAKSHAK\RAKSHAK.exe. Run in PowerShell on Windows with Python 3.11 or 3.12.
$ErrorActionPreference = "Stop"
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw "Installing packages failed" }
.\.venv\Scripts\python -m pytest -q
if ($LASTEXITCODE -ne 0) { throw "Tests failed" }
.\.venv\Scripts\pyinstaller --noconfirm --windowed --name RAKSHAK --uac-admin `
  --add-data "rakshak\ui;rakshak\ui" `
  --add-data "rakshak\rules;rakshak\rules" `
  --add-data "rakshak\yara_rules;rakshak\yara_rules" `
  --add-data "rakshak\data;rakshak\data" `
  --add-data "rakshak\apk\rules;rakshak\apk\rules" `
  --collect-data androguard --collect-submodules uvicorn `
  --hidden-import win32evtlog --hidden-import pystray._win32 `
  --hidden-import watchdog.observers.winapi --hidden-import win32serviceutil `
  --exclude-module IPython --exclude-module matplotlib `
  launcher.py
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
Write-Host "Testing the built app (Windows will ask for administrator permission)..."
$sample = Join-Path $PSScriptRoot "tests\fixtures\trojan_like_sample.apk"
$test = Start-Process (Join-Path $PSScriptRoot "dist\RAKSHAK\RAKSHAK.exe") `
  -ArgumentList "--selftest `"$sample`"" -Wait -PassThru
if ($test.ExitCode -ne 0) { throw "The built app could not scan an APK. Send %LOCALAPPDATA%\RAKSHAK\rakshak.log" }
Write-Host "Done: dist\RAKSHAK\RAKSHAK.exe"
