<#
.SYNOPSIS
  Create a free local self-signed Authenticode code-signing certificate for QA/lab testing ONLY.
  NOTE: Self-signed certs do NOT clear Windows SmartScreen warnings on other PCs; that requires
  a CA-issued EV/OV certificate. Zero cost for local development and signing pipeline testing.
#>
param(
  [string]$Subject = "CN=RAKSHAK Local QA Code Signing",
  [int]$ValidYears = 2
)
$ErrorActionPreference = "Stop"
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject $Subject `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -KeyAlgorithm RSA `
  -KeyLength 3072 `
  -HashAlgorithm SHA256 `
  -NotAfter (Get-Date).AddYears($ValidYears)
Write-Host "Created local QA code-signing certificate:"
Write-Host "  Subject:    $($cert.Subject)"
Write-Host "  Thumbprint: $($cert.Thumbprint)"
Write-Host "  Expires:    $($cert.NotAfter)"
Write-Host "`nUse with build.ps1 (when Windows SDK signtool.exe is installed):"
Write-Host "  powershell -ExecutionPolicy Bypass -File build.ps1 -CertThumbprint $($cert.Thumbprint)"
