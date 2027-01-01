#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Safe, reversible elevated Windows 11 verification harness for RAKSHAK.
  Works when launched from C:\Windows\system32 or any other directory:
    powershell -ExecutionPolicy Bypass -File "C:\Users\Srija\mystudies\projects\rakshak-windows-v0.3\rakshak-windows\scripts\verify_elevated_windows.ps1" -TestAccount -TestService
#>
param(
  [string]$PythonExe = "",
  [switch]$TestAccount,
  [switch]$TestService,
  [string]$OutputJson = ""
)
$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
  if (-not $PythonExe) {
    $p312 = Join-Path $RepoRoot ".venv312\Scripts\python.exe"
    $pDef = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    $PythonExe = if (Test-Path $p312) { $p312 } else { $pDef }
  }
  if (-not $OutputJson) {
    $OutputJson = Join-Path $RepoRoot "elevated_verification_report.json"
  }
  Write-Host "Repo root: $RepoRoot"
  Write-Host "Python:    $PythonExe"

  $results = [ordered]@{
    timestamp = (Get-Date -Format "o")
    repo_root = $RepoRoot
    os = [System.Environment]::OSVersion.VersionString
    is_admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    checks = @()
  }

  function Add-Check([string]$Name, [bool]$Passed, [string]$Detail) {
    $status = if ($Passed) { "PASS" } else { "FAIL" }
    Write-Host "[$status] $Name - $Detail"
    $results.checks += [ordered]@{ name = $Name; passed = $Passed; detail = $Detail }
  }

  # 1. Security Event Log read check
  try {
    $ev = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
    Add-Check "Security Event Log" $true "Readable (latest EventId=$($ev.Id))"
  } catch {
    Add-Check "Security Event Log" $false $_.Exception.Message
  }

  # 2. Sysmon Operational channel check (optional opt-in)
  try {
    $sm = Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction Stop
    Add-Check "Sysmon Operational" $sm.IsEnabled "Found (IsEnabled=$($sm.IsEnabled), Records=$($sm.RecordCount))"
  } catch {
    Add-Check "Sysmon Operational" $false "Not installed (opt-in: sysmon64.exe -accepteula -i rakshak\rules\sysmon-config.xml)"
  }

  # 3. Firewall block + undo on documentation test IP 45.33.32.156
  $ruleName = "RAKSHAK-VERIFY-TEST"
  try {
    netsh advfirewall firewall add rule name=$ruleName dir=out action=block remoteip=45.33.32.156 | Out-Null
    $added = $LASTEXITCODE -eq 0
    $shown = netsh advfirewall firewall show rule name=$ruleName 2>&1 | Out-String
    netsh advfirewall firewall delete rule name=$ruleName | Out-Null
    $deleted = $LASTEXITCODE -eq 0
    Add-Check "Firewall netsh add/show/undo" ($added -and $deleted -and ($shown -match "45.33.32.156")) "add=$added delete=$deleted"
  } catch {
    netsh advfirewall firewall delete rule name=$ruleName 2>$null | Out-Null
    Add-Check "Firewall netsh add/show/undo" $false $_.Exception.Message
  }

  # 4. NTFS ACL hardening check via rakshak.acl
  $tmpDir = Join-Path $env:TEMP ("rakshak-acl-test-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
  try {
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $testFile = Join-Path $tmpDir "sample.quarantine"
    Set-Content -Path $testFile -Value "quarantine test" -Encoding ASCII
    & $PythonExe -c "from pathlib import Path; from rakshak import acl; acl.lock_quarantine_file(Path(r'$testFile')); acl.unlock_quarantine_file(Path(r'$testFile'))"
    Add-Check "NTFS Quarantine ACL lock/unlock" ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
  } catch {
    Add-Check "NTFS Quarantine ACL lock/unlock" $false $_.Exception.Message
  } finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }

  # 5. Optional disposable local user disable/enable/cleanup
  if ($TestAccount) {
    $u = "rkshk_tmp_" + (Get-Random -Minimum 1000 -Maximum 9999)
    # Keep <= 14 chars so net.exe never prompts interactively for Windows 2000 compatibility confirmation
    $pw = "Rk" + [guid]::NewGuid().ToString("N").Substring(0, 8) + "a1!"
    try {
      net user $u $pw /add | Out-Null
      net user $u /active:no | Out-Null
      $disabled = $LASTEXITCODE -eq 0
      net user $u /active:yes | Out-Null
      $reenabled = $LASTEXITCODE -eq 0
      Add-Check "Local account disable/enable" ($disabled -and $reenabled) "user=$u disabled=$disabled reenabled=$reenabled"
    } catch {
      Add-Check "Local account disable/enable" $false $_.Exception.Message
    } finally {
      net user $u /delete 2>$null | Out-Null
    }
  } else {
    Add-Check "Local account disable/enable" $true "Skipped (re-run with -TestAccount)"
  }

  # 6. Optional Windows Service install/start/stop/remove smoke check
  if ($TestService) {
    try {
      $instOut = (& $PythonExe -m rakshak.service install 2>&1 | Out-String).Trim()
      $startOut = (& $PythonExe -m rakshak.service start 2>&1 | Out-String).Trim()
      Start-Sleep -Seconds 3
      $svc = Get-Service -Name "RAKSHAKService" -ErrorAction Stop
      $running = $svc.Status -eq "Running"
      $detail = "status=$($svc.Status)"
      if (-not $running) {
        $crashLog = "C:\ProgramData\RAKSHAK\service-crash.log"
        if (Test-Path $crashLog) {
          $detail += " crash=$((Get-Content $crashLog -Tail 5) -join ' | ')"
        } else {
          $evErr = Get-WinEvent -FilterHashtable @{LogName="Application"; StartTime=(Get-Date).AddMinutes(-2)} -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -match "PythonService|RAKSHAK" -or $_.Message -match "RAKSHAKService" } |
            Select-Object -First 1 -ExpandProperty Message
          if ($evErr) { $detail += " event=$($evErr -replace '\s+', ' ')" }
          elseif ($startOut) { $detail += " start=$startOut" }
        }
      }
      & $PythonExe -m rakshak.service stop 2>$null | Out-Null
      & $PythonExe -m rakshak.service remove 2>$null | Out-Null
      Add-Check "Windows Service lifecycle" $running $detail
    } catch {
      & $PythonExe -m rakshak.service stop 2>$null | Out-Null
      & $PythonExe -m rakshak.service remove 2>$null | Out-Null
      Add-Check "Windows Service lifecycle" $false $_.Exception.Message
    }
  } else {
    Add-Check "Windows Service lifecycle" $true "Skipped (re-run with -TestService)"
  }

  # 7. CLI audit + SHA-256 build manifest verification
  try {
    $out = & $PythonExe -m rakshak.cli verify-audit 2>&1 | Out-String
    Add-Check "CLI verify-audit" ($LASTEXITCODE -eq 0) $out.Trim()
  } catch {
    Add-Check "CLI verify-audit" $false $_.Exception.Message
  }
  $manifestPath = Join-Path $RepoRoot "dist\RAKSHAK\manifest.json"
  if (Test-Path $manifestPath) {
    try {
      $mout = & $PythonExe -m rakshak.cli verify-manifest $manifestPath (Join-Path $RepoRoot "rakshak") 2>&1 | Out-String
      Add-Check "SHA-256 build manifest" ($LASTEXITCODE -eq 0) (($mout -replace "\s+", " ").Trim())
    } catch {
      Add-Check "SHA-256 build manifest" $false $_.Exception.Message
    }
  }

  $results | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputJson -Encoding UTF8
  Write-Host "`nSaved elevated verification report to: $OutputJson"
} finally {
  Pop-Location
}
