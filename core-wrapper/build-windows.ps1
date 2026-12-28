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
# update keys (gradle.properties app.updateKeys): the service checks the signature of an update before it makes
# the protected installer copy (service_update_windows.go). No keys = the service does not offer it.
$keyLine = Get-Content (Join-Path $PSScriptRoot '..\gradle.properties') | Where-Object { $_ -match '^\s*app\.updateKeys\s*=' } | Select-Object -First 1
$updateKeys = if ($keyLine) { (($keyLine -split '=', 2)[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Za-z0-9+/=]+$' }) -join ',' } else { '' }
if (-not $updateKeys) { Write-Warning 'app.updateKeys is empty: the service will not make protected installer copies' }
go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags "-s -w -buildid= -checklinkname=0 -X anikacore.updateKeys=$updateKeys" -o $Out .\dll
if ($LASTEXITCODE -ne 0) { throw "go build failed: $LASTEXITCODE" }
# ping worker: a small exe next to the DLL; the app starts it per server
$Worker = Join-Path (Split-Path $Out) 'anika-ping.exe'
& $env:CC -O2 -s -o $Worker .\worker\anika-ping.c
if ($LASTEXITCODE -ne 0) { throw "worker build failed: $LASTEXITCODE" }
# tunnel service: Windows runs it as a service (installer); it loads the DLL
$Service = Join-Path (Split-Path $Out) 'anika-service.exe'
& $env:CC -O2 -s -municode -o $Service .\worker\anika-service.c
if ($LASTEXITCODE -ne 0) { throw "service build failed: $LASTEXITCODE" }
# elevation step: the only program the app and the uninstaller run as administrator (it cleans Java's environment)
# it runs only the app's own program file: its name comes from app.name (gradle.properties)
$nameLine = Get-Content (Join-Path $PSScriptRoot '..\gradle.properties') | Where-Object { $_ -match '^\s*app\.name\s*=' } | Select-Object -First 1
$appName = if ($nameLine) { ($nameLine -split '=', 2)[1].Trim() } else { '' }
if ($appName -notmatch '^[A-Za-z0-9]+$') { throw "app.name in gradle.properties must be letters and digits: '$appName'" }
$Admin = Join-Path (Split-Path $Out) 'anika-admin.exe'
& $env:CC -O2 -s -municode "-DAPP_NAME=$appName" -o $Admin .\worker\anika-admin.c
if ($LASTEXITCODE -ne 0) { throw "admin helper build failed: $LASTEXITCODE" }
Get-FileHash $Out, $Worker, $Service, $Admin -Algorithm SHA256 | Format-List Hash, Path
