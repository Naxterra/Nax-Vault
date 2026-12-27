param(
    [string]$Version = "0.2.0",
    [string]$IsccPath = (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe")
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PublishDir = Join-Path $RepoRoot "artifacts\publish\win-x64"
$ArtifactsDir = Join-Path $RepoRoot "artifacts"

if (-not (Test-Path $IsccPath)) {
    throw "Inno Setup 7 ISCC.exe not found at '$IsccPath'. Install it with: winget install JRSoftware.InnoSetup.7"
}

Write-Host "Running unit tests..."
dotnet test (Join-Path $RepoRoot "Nax-Vault.slnx") -c Release
if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

if (Test-Path $PublishDir) {
    Remove-Item -LiteralPath $PublishDir -Recurse -Force
}

Write-Host "Publishing Nax-Vault v$Version (win-x64)..."
dotnet publish (Join-Path $RepoRoot "src\NaxVault.App\NaxVault.App.csproj") `
    -c Release -r win-x64 --self-contained false `
    -p:Version=$Version `
    -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "Publish failed." }

Write-Host "Building Inno Setup 7 installer..."
& $IsccPath "/DMyAppVersion=$Version" (Join-Path $RepoRoot "installer\Nax-Vault.iss")
if ($LASTEXITCODE -ne 0) { throw "ISCC failed." }

$SetupExe = Join-Path $ArtifactsDir "Nax-Vault-Setup-$Version.exe"
$Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $SetupExe).Hash.ToLowerInvariant()
$ShaPath = "$SetupExe.sha256"
"$Hash  $(Split-Path -Leaf $SetupExe)" | Set-Content -LiteralPath $ShaPath -Encoding ASCII

Write-Host "Built installer: $SetupExe"
Write-Host "SHA-256: $Hash"
