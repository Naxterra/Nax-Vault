param(
    [string]$InstallDir = "C:\Program Files\Nax-Vault",
    [string]$CertSubject = "CN=Naxterra"
)

$ErrorActionPreference = "Stop"

$msixPath = Join-Path $InstallDir "NaxVault.Identity.msix"
$certPath = Join-Path $InstallDir "NaxVault.Identity.cer"

if (-not (Test-Path $msixPath)) {
    throw "Missing sparse package '$msixPath'. Reinstall Nax-Vault or run build-release.ps1 first."
}

$certAlreadyTrusted = $false
if (Test-Path $certPath) {
    $cerObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certPath)
    $certAlreadyTrusted = (Test-Path "Cert:\LocalMachine\TrustedPeople\$($cerObj.Thumbprint)") -and (Test-Path "Cert:\LocalMachine\Root\$($cerObj.Thumbprint)")
}

if (-not $certAlreadyTrusted -and (Test-Path $certPath)) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        throw "Run this script from an elevated (Administrator) PowerShell prompt once so the local code-signing certificate can be trusted."
    }
    Write-Host "Trusting local code-signing certificate in LocalMachine\TrustedPeople and LocalMachine\Root..."
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\TrustedPeople" | Out-Null
    Import-Certificate -FilePath $certPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
}

$existing = Get-AppxPackage -Name "Naxterra.NaxVault" -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "Removing previous Naxterra.NaxVault package identity..."
    Remove-AppxPackage -Package $existing.PackageFullName
}

Write-Host "Registering Sparse MSIX Package Identity for '$InstallDir'..."
Add-AppxPackage -Path $msixPath -ExternalLocation $InstallDir

Write-Host "Done! Restart Nax-Vault, open Settings > Windows 11 Passkey Provider, and click 'Register & Sync Passkeys'."
