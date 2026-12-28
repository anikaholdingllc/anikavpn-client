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
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
# gomobile writes the folder of the sources into the library: build from a neutral copy of them
$src = 'C:\dev\build\anikacore'
robocopy $PSScriptRoot $src /MIR /XD "$PSScriptRoot\out" /NJH /NJS /NFL /NDL /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "copy of the sources failed: $LASTEXITCODE" }
Set-Location $src
gomobile bind -target 'android/arm64,android/arm' -androidapi 24 -trimpath -ldflags '-s -w -buildid= -checklinkname=0' -o $Out .
if ($LASTEXITCODE -ne 0) { throw "gomobile bind failed: $LASTEXITCODE" }
Get-FileHash $Out -Algorithm SHA256 | Format-List Hash, Path
