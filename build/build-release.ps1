param(
    [string]$Version = "1.1.0",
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
dotnet test (Join-Path $RepoRoot "Nax-Vault.slnx") -c Release -p:EnableSourceControlManagerQueries=false
if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

if (Test-Path $PublishDir) {
    Remove-Item -LiteralPath $PublishDir -Recurse -Force
}

Write-Host "Publishing Nax-Vault v$Version (win-x64)..."
dotnet publish (Join-Path $RepoRoot "src\NaxVault.App\NaxVault.App.csproj") `
    -c Release -r win-x64 --self-contained false `
    -p:Version=$Version `
    -p:EnableSourceControlManagerQueries=false `
    -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "Publish failed." }

# Build and sign Sparse MSIX identity package for Windows 11 Passkey Provider (if Windows SDK tools are installed)
$makeAppx = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter "makeappx.exe" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -Last 1 -ExpandProperty FullName
$signTool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\x64\\' } | Select-Object -Last 1 -ExpandProperty FullName
$sparseDir = Join-Path $RepoRoot "installer\SparsePackage"
if ($makeAppx -and $signTool -and (Test-Path $sparseDir)) {
    Write-Host "Building Sparse MSIX identity package for Windows 11 Passkeys..."
    $msixOut = Join-Path $PublishDir "NaxVault.Identity.msix"
    $cerOut = Join-Path $PublishDir "NaxVault.Identity.cer"
    & $makeAppx pack /nv /o /d $sparseDir /p $msixOut
    if ($LASTEXITCODE -ne 0) { throw "makeappx pack failed." }

    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=Naxterra" -and $_.EnhancedKeyUsageList.ObjectId -contains "1.3.6.1.5.5.7.3.3" } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type Custom -Subject "CN=Naxterra" -KeyUsage DigitalSignature -FriendlyName "Nax-Vault Local Passkey Identity" -CertStoreLocation "Cert:\CurrentUser\My" -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}") -NotAfter (Get-Date).AddYears(10)
    }
    Export-Certificate -Cert $cert -FilePath $cerOut -Force | Out-Null
    & $signTool sign /fd SHA256 /sha1 $cert.Thumbprint $msixOut
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed." }
    Copy-Item -LiteralPath (Join-Path $RepoRoot "installer\Register-WindowsPasskeyProvider.ps1") -Destination $PublishDir -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot "installer\Unregister-WindowsPasskeyProvider.ps1") -Destination $PublishDir -Force
    $assetsOut = Join-Path $PublishDir "Assets"
    New-Item -ItemType Directory -Force -Path $assetsOut | Out-Null
    Copy-Item -Path (Join-Path $sparseDir "Assets\*.png") -Destination $assetsOut -Force
}

Write-Host "Building Inno Setup 7 installer..."
& $IsccPath "/DMyAppVersion=$Version" (Join-Path $RepoRoot "installer\Nax-Vault.iss")
if ($LASTEXITCODE -ne 0) { throw "ISCC failed." }

$SetupExe = Join-Path $ArtifactsDir "Nax-Vault-Setup-$Version.exe"
$Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $SetupExe).Hash.ToLowerInvariant()
$ShaPath = "$SetupExe.sha256"
"$Hash  $(Split-Path -Leaf $SetupExe)" | Set-Content -LiteralPath $ShaPath -Encoding ASCII

Write-Host "Built installer: $SetupExe"
Write-Host "SHA-256: $Hash"
