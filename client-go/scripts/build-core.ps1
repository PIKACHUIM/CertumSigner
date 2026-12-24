# 复制 certumcore.dll 到 Go 包并更新 nsgo-natives.yaml 的 SHA-256
param(
  [string]$Dll = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Dll) { $Dll = Join-Path $root "..\build-capi\Release\certumcore.dll" }
$dest = Join-Path $root "corelib\lib\windows-x64\certumcore.dll"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
Copy-Item $Dll $dest -Force
$sha = (Get-FileHash $dest -Algorithm SHA256).Hash.ToLower()
$manifest = Join-Path $root "corelib\nsgo-natives.yaml"
$text = [System.IO.File]::ReadAllText($manifest)
$text = [regex]::Replace($text, '(windows_x64:\s*\r?\n\s*- name: certumcore\.dll\s*\r?\n\s*path: [^\r\n]+\r?\n\s*sha256: ")[0-9a-fA-F]{64}(")', "`${1}$sha`${2}")
[System.IO.File]::WriteAllText($manifest, $text, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "certumcore.dll -> $dest (sha256 $sha)"
