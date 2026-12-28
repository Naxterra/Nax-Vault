$ErrorActionPreference = "SilentlyContinue"

$existing = Get-AppxPackage -Name "Naxterra.NaxVault"
if ($existing) {
    Remove-AppxPackage -Package $existing.PackageFullName
}
