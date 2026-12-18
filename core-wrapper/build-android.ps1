# Builds anikacore.aar (Android) from the pinned Xray-core. Usage: powershell -File build-android.ps1 [-Out path]
param([string]$Out = "$PSScriptRoot\out\anikacore.aar")
$ErrorActionPreference = 'Stop'
$env:GOROOT = 'C:\dev\go'
$env:GOPATH = 'C:\dev\gopath'
$env:GOFLAGS = '-modcacherw'
$env:GOTOOLCHAIN = 'local'
$env:ANDROID_HOME = 'C:\dev\android-sdk'
$env:ANDROID_NDK_HOME = 'C:\dev\android-sdk\ndk\28.2.13676358'
$env:PATH = "C:\dev\go\bin;C:\dev\gopath\bin;$env:PATH"
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
Set-Location $PSScriptRoot
gomobile bind -target 'android/arm64,android/arm' -androidapi 24 -trimpath -ldflags '-s -w -buildid= -checklinkname=0' -o $Out .
if ($LASTEXITCODE -ne 0) { throw "gomobile bind failed: $LASTEXITCODE" }
Get-FileHash $Out -Algorithm SHA256 | Format-List Hash, Path
