# Builds dist\KidGuard-<Version>-x64.msi (+ SHA256SUMS.txt). Needs the .NET 8 SDK and the WiX CLI:
#   dotnet tool install --global wix --version 5.0.2 ; wix extension add --global WixToolset.UI.wixext/5.0.2
# Usage: powershell -File scripts\build-installer.ps1 [-Version 1.2.3]
param([string]$Version = "0.1.0")
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\.."
$dist = Join-Path $root "dist"
New-Item -ItemType Directory -Force $dist | Out-Null

dotnet publish "$root\src\KidGuard\KidGuard.csproj" -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:Version=$Version -o "$dist\exe"
if ($LASTEXITCODE -ne 0) { throw "publish failed" }

$msi = Join-Path $dist "KidGuard-$Version-x64.msi"
wix build -arch x64 -ext WixToolset.UI.wixext -d Version=$Version -d "ExePath=$dist\exe\kidguard.exe" -d "ReadmePath=$root\README.md" `
    -o $msi "$root\installer\Package.wxs" "$root\installer\Dialogs.wxs"
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }

$hash = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
"$hash  $(Split-Path $msi -Leaf)" | Set-Content -Encoding ascii (Join-Path $dist "SHA256SUMS.txt")
Write-Host "Done: $msi"
