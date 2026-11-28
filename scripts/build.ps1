<#
.SYNOPSIS
  Builds dig.exe for each Windows architecture and packages release zips.

.DESCRIPTION
  Two phases, so a release can sign the executables in between:
    Build    compiles dist/bin/<arch>/dig.exe (with a Windows version resource)
    Package  zips each dig.exe with its docs, copies the bare .exe and writes SHA256SUMS.txt
  The default, All, runs both.

.EXAMPLE
  ./scripts/build.ps1 -Version 1.0.0
.EXAMPLE
  ./scripts/build.ps1 -Version 1.0.0 -Phase Build -RequireVersionInfo   # then sign dist/bin, then:
  ./scripts/build.ps1 -Version 1.0.0 -Phase Package
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+([-+].*)?$')]
    [string]$Version,

    [string[]]$Arch = @('amd64', 'arm64', '386'),

    [ValidateSet('All', 'Build', 'Package')]
    [string]$Phase = 'All',

    [string]$OutDir = (Join-Path $PSScriptRoot '..\dist'),

    # Skip embedding the version resource (file properties) entirely.
    [switch]$NoVersionInfo,

    # Fail instead of warning when the version resource can't be generated.
    [switch]$RequireVersionInfo
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = Resolve-Path $OutDir
$binDir = Join-Path $OutDir 'bin'
$goWinres = 'github.com/tc-hib/go-winres@v0.3.3'

# Windows version resources need a numeric a.b.c.d version.
$numeric = ($Version -split '[-+]')[0] + '.0'

function New-VersionResource {
    $template = Join-Path $root 'cmd\dig\winres\winres.json'
    $json = Get-Content -Raw $template | ConvertFrom-Json
    $json.RT_MANIFEST.'#1'.'0409'.identity.version = $numeric
    $ver = $json.RT_VERSION.'#1'.'0000'
    $ver.fixed.file_version = $numeric
    $ver.fixed.product_version = $numeric
    $ver.info.'0409'.FileVersion = $Version
    $ver.info.'0409'.ProductVersion = $Version

    $tmp = Join-Path ([IO.Path]::GetTempPath()) "windig-winres-$PID.json"
    $json | ConvertTo-Json -Depth 20 | Set-Content -Encoding utf8NoBOM $tmp
    try {
        Push-Location $root
        go run $goWinres make --in $tmp --out cmd/dig/rsrc --arch ($Arch -join ',')
        if ($LASTEXITCODE -ne 0) { throw "go-winres exited with code $LASTEXITCODE" }
    } finally {
        Pop-Location
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    }
}

function Invoke-Build {
    $syso = Join-Path $root 'cmd\dig\rsrc_windows_*.syso'
    Remove-Item -Force $syso -ErrorAction SilentlyContinue
    if (-not $NoVersionInfo) {
        try {
            New-VersionResource
        } catch {
            if ($RequireVersionInfo) { throw }
            Write-Warning "Building without a version resource: $_"
        }
    }

    $env:CGO_ENABLED = '0'   # pure Go: one self-contained .exe, no DLLs
    $env:GOOS = 'windows'
    try {
        foreach ($a in $Arch) {
            $env:GOARCH = $a
            $exe = Join-Path $binDir "$a\dig.exe"
            New-Item -ItemType Directory -Force -Path (Split-Path $exe) | Out-Null
            Write-Host "Building $exe"
            Push-Location $root
            try {
                go build -trimpath -ldflags "-s -w -X main.version=$Version" -o $exe ./cmd/dig
                if ($LASTEXITCODE -ne 0) { throw "go build failed for $a" }
            } finally {
                Pop-Location
            }
        }
    } finally {
        Remove-Item Env:GOARCH, Env:GOOS, Env:CGO_ENABLED -ErrorAction SilentlyContinue
        Remove-Item -Force $syso -ErrorAction SilentlyContinue
    }
}

function Invoke-Package {
    $sums = @()
    foreach ($a in $Arch) {
        $exe = Join-Path $binDir "$a\dig.exe"
        if (-not (Test-Path $exe)) { throw "Missing $exe; run the Build phase first" }

        $stage = Join-Path $OutDir "stage-$a"
        Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $stage | Out-Null
        Copy-Item $exe $stage
        foreach ($doc in 'LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md') {
            Copy-Item (Join-Path $root $doc) $stage
        }

        $zip = Join-Path $OutDir "dig_${Version}_windows_$a.zip"
        Remove-Item -Force $zip -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip
        Remove-Item -Recurse -Force $stage

        # Bare executable for people who just want the single file.
        $bare = Join-Path $OutDir "dig_${Version}_windows_$a.exe"
        Copy-Item $exe $bare -Force

        foreach ($f in @($zip, $bare)) {
            $sums += "$((Get-FileHash -Algorithm SHA256 $f).Hash)  $(Split-Path -Leaf $f)"
        }
    }
    $sums | Set-Content -Encoding ascii (Join-Path $OutDir 'SHA256SUMS.txt')
    Write-Host ''
    Get-Content (Join-Path $OutDir 'SHA256SUMS.txt')
}

if ($Phase -in 'All', 'Build') { Invoke-Build }
if ($Phase -in 'All', 'Package') { Invoke-Package }
