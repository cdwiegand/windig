<#
.SYNOPSIS
  Builds dig.exe for each Windows architecture and packages release zips.

.EXAMPLE
  ./scripts/build.ps1 -Version 1.0.0
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+([-+].*)?$')]
    [string]$Version,

    [string[]]$Arch = @('amd64', 'arm64', '386'),

    [string]$OutDir = (Join-Path $PSScriptRoot '..\dist')
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = Resolve-Path $OutDir

$env:CGO_ENABLED = '0'   # pure Go: one self-contained .exe, no DLLs
$env:GOOS = 'windows'
$sums = @()

foreach ($a in $Arch) {
    $env:GOARCH = $a
    $stage = Join-Path $OutDir "stage-$a"
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $stage | Out-Null

    $exe = Join-Path $stage 'dig.exe'
    Write-Host "Building $exe ($a)"
    Push-Location $root
    try {
        go build -trimpath -ldflags "-s -w -X main.version=$Version" -o $exe ./cmd/dig
        if ($LASTEXITCODE -ne 0) { throw "go build failed for $a" }
    } finally {
        Pop-Location
    }

    Copy-Item (Join-Path $root 'LICENSE') $stage
    Copy-Item (Join-Path $root 'README.md') $stage
    Copy-Item (Join-Path $root 'THIRD_PARTY_NOTICES.md') $stage

    $zip = Join-Path $OutDir "dig_${Version}_windows_$a.zip"
    Remove-Item -Force $zip -ErrorAction SilentlyContinue
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip

    # Bare executable for people who just want the single file.
    $bare = Join-Path $OutDir "dig_${Version}_windows_$a.exe"
    Copy-Item $exe $bare -Force

    foreach ($f in @($zip, $bare)) {
        $hash = (Get-FileHash -Algorithm SHA256 $f).Hash
        $sums += "$hash  $(Split-Path -Leaf $f)"
    }
    Remove-Item -Recurse -Force $stage
}

Remove-Item Env:GOARCH, Env:GOOS, Env:CGO_ENABLED -ErrorAction SilentlyContinue
$sums | Set-Content -Encoding ascii (Join-Path $OutDir 'SHA256SUMS.txt')
Write-Host ''
Get-Content (Join-Path $OutDir 'SHA256SUMS.txt')
