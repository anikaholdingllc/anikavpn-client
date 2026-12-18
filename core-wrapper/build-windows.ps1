# Builds anikacore.dll (Windows x64) from the pinned Xray-core. Usage: powershell -File build-windows.ps1 [-Out path]
# Needs Go in C:\dev\go and llvm-mingw in C:\dev\llvm-mingw. Exports: dll\main.go.
param([string]$Out = "$PSScriptRoot\out\anikacore.dll")
$ErrorActionPreference = 'Stop'
$env:GOROOT = 'C:\dev\go'
$env:GOPATH = 'C:\dev\gopath'
$env:GOFLAGS = '-modcacherw'
$env:GOTOOLCHAIN = 'local'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '1'
$env:CC = 'C:\dev\llvm-mingw\bin\x86_64-w64-mingw32-clang.exe'
$env:PATH = "C:\dev\go\bin;C:\dev\llvm-mingw\bin;$env:PATH"
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
Set-Location $PSScriptRoot
go build -buildmode=c-shared -trimpath -ldflags '-s -w -buildid= -checklinkname=0' -o $Out .\dll
if ($LASTEXITCODE -ne 0) { throw "go build failed: $LASTEXITCODE" }
# ping worker: a small exe next to the DLL; the app starts it per server
$Worker = Join-Path (Split-Path $Out) 'anika-ping.exe'
& $env:CC -O2 -s -o $Worker .\worker\anika-ping.c
if ($LASTEXITCODE -ne 0) { throw "worker build failed: $LASTEXITCODE" }
Get-FileHash $Out, $Worker -Algorithm SHA256 | Format-List Hash, Path
