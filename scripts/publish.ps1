# Build on a Windows machine with the .NET 8 SDK installed (run from the repo root).
dotnet publish "$PSScriptRoot\..\src\KidGuard\KidGuard.csproj" -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o "$PSScriptRoot\..\dist"
Write-Host "Done: dist\kidguard.exe"
