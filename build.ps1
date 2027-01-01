# Builds dist\RAKSHAK\RAKSHAK.exe with optional Authenticode signing.
# Run in PowerShell on Windows with Python 3.12 (recommended for yara-python==4.5.4 wheel).
param(
  [string]$PythonExe = "",
  [string]$CertThumbprint = "",
  [string]$TimestampUrl = "http://timestamp.digicert.com",
  [switch]$SkipSelfTest
)
$ErrorActionPreference = "Stop"

if (-not $PythonExe) {
  if (Get-Command py -ErrorAction SilentlyContinue) {
    $py312 = & py -3.12 -c "import sys; print(sys.executable)" 2>$null
    if ($LASTEXITCODE -eq 0 -and $py312) { $PythonExe = $py312.Trim() }
  }
  if (-not $PythonExe) { $PythonExe = (Join-Path $PSScriptRoot ".venv\Scripts\python.exe") }
}
if (-not (Test-Path $PythonExe)) { throw "Python executable not found: $PythonExe" }
Write-Host "Using Python: $PythonExe"

if (-not (Test-Path ".venv\Scripts\python.exe")) {
  & $PythonExe -m venv .venv
}
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw "Installing packages failed" }
.\.venv\Scripts\python.exe -m pytest -q
if ($LASTEXITCODE -ne 0) { throw "Tests failed" }

.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --windowed --name RAKSHAK --uac-admin `
  --icon "rakshak\ui\rakshak.ico" `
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

$exe = Join-Path $PSScriptRoot "dist\RAKSHAK\RAKSHAK.exe"

# Optional Authenticode signing (requires EV/OV code-signing cert in cert store to clear SmartScreen)
if ($CertThumbprint) {
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*\x64\*" } | Select-Object -First 1 -ExpandProperty FullName
  if (-not $signtool) { throw "signtool.exe not found. Install Windows SDK Signing Tools." }
  Write-Host "Signing $exe using thumbprint $CertThumbprint..."
  & $signtool sign /sha1 $CertThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $exe
  if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed" }
  & $signtool verify /pa $exe
  if ($LASTEXITCODE -ne 0) { Write-Warning "Signature verification reported a warning (expected for self-signed QA certs)." }
} else {
  Write-Warning "No -CertThumbprint supplied; dist\RAKSHAK\RAKSHAK.exe is UNSIGNED (Windows SmartScreen will warn)."
}

# Generate BOM-free UTF-8 SHA-256 integrity manifest alongside build
$manifestJson = (.\.venv\Scripts\python.exe -m rakshak.cli manifest rakshak) -join "`n"
[System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "dist\RAKSHAK\manifest.json"), $manifestJson, [System.Text.UTF8Encoding]::new($false))

if (-not $SkipSelfTest) {
  Write-Host "Testing the built app (Windows may ask for administrator permission)..."
  $sample = Join-Path $PSScriptRoot "tests\fixtures\trojan_like_sample.apk"
  $test = Start-Process $exe -ArgumentList "--selftest `"$sample`"" -Wait -PassThru
  if ($test.ExitCode -ne 0) { throw "The built app could not scan an APK. Check %LOCALAPPDATA%\RAKSHAK\rakshak.log" }
}
Write-Host "Done: $exe"
