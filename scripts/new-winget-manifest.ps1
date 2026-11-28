<#
.SYNOPSIS
  Generates winget manifests for a published release.

.DESCRIPTION
  Reads dist/SHA256SUMS.txt (written by build.ps1) and writes the three winget
  manifest files under manifests/w/WiegandTech/Dig/<version>/, ready to submit
  to https://github.com/microsoft/winget-pkgs. The hashes must come from the
  exact zips attached to the GitHub release.

.EXAMPLE
  ./scripts/new-winget-manifest.ps1 -Version 1.0.0
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version,

    [string]$ReleaseDate = (Get-Date -Format 'yyyy-MM-dd'),
    [string]$Repo = 'cdwiegand/windig',
    [string]$SumsFile = (Join-Path $PSScriptRoot '..\dist\SHA256SUMS.txt'),
    [string]$OutRoot = (Join-Path $PSScriptRoot '..\manifests')
)

$ErrorActionPreference = 'Stop'
$id = 'WiegandTech.Dig'
$manifestVersion = '1.28.0'

$sums = @{}
foreach ($line in Get-Content $SumsFile) {
    $hash, $file = $line -split '\s+', 2
    $sums[$file.Trim()] = $hash.ToUpperInvariant()
}

$archMap = [ordered]@{ x64 = 'amd64'; arm64 = 'arm64'; x86 = '386' }
$installers = foreach ($wingetArch in $archMap.Keys) {
    $zip = "dig_${Version}_windows_$($archMap[$wingetArch]).zip"
    if (-not $sums.ContainsKey($zip)) { throw "No SHA256 for $zip in $SumsFile" }
@"
- Architecture: $wingetArch
  InstallerUrl: https://github.com/$Repo/releases/download/v$Version/$zip
  InstallerSha256: $($sums[$zip])
"@
}

$dir = Join-Path $OutRoot "w\WiegandTech\Dig\$Version"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$header = '# Created by windig scripts/new-winget-manifest.ps1'

@"
$header
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.$manifestVersion.schema.json

PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $manifestVersion
"@ | Set-Content -Encoding utf8NoBOM (Join-Path $dir "$id.yaml")

@"
$header
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.$manifestVersion.schema.json

PackageIdentifier: $id
PackageVersion: $Version
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: dig.exe
  PortableCommandAlias: dig
Commands:
- dig
ReleaseDate: $ReleaseDate
Installers:
$($installers -join "`n")
ManifestType: installer
ManifestVersion: $manifestVersion
"@ | Set-Content -Encoding utf8NoBOM (Join-Path $dir "$id.installer.yaml")

@"
$header
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.$manifestVersion.schema.json

PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: WiegandTech
PublisherUrl: https://github.com/cdwiegand
PublisherSupportUrl: https://github.com/$Repo/issues
Author: Chris Wiegand
PackageName: dig (windig)
PackageUrl: https://github.com/$Repo
License: MIT
LicenseUrl: https://github.com/$Repo/blob/main/LICENSE
Copyright: Copyright (c) 2026 Chris Wiegand
ShortDescription: A native Windows port of the dig DNS lookup utility, as a single executable.
Description: |-
  windig is a DiG-compatible DNS lookup tool for Windows written in Go. It ships as one
  self-contained dig.exe and mirrors dig's command line and output: +short, +trace, -x,
  AXFR/IXFR, TSIG, EDNS options (DNSSEC, NSID, cookies, client subnet), batch files and
  .digrc. It also supports DNS over TCP, TLS and HTTPS, and it uses the DNS servers
  configured on your Windows network adapters by default.
Moniker: dig
Tags:
- dig
- dns
- dns-over-https
- dns-over-tls
- doh
- dot
- network
- nslookup
ReleaseNotesUrl: https://github.com/$Repo/releases/tag/v$Version
ManifestType: defaultLocale
ManifestVersion: $manifestVersion
"@ | Set-Content -Encoding utf8NoBOM (Join-Path $dir "$id.locale.en-US.yaml")

Write-Host "Wrote winget manifests to $dir"
