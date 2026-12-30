#requires -Version 7.0
<#
.SYNOPSIS
Builds reproducible ADIOE release bundles, SPDX SBOMs and SHA-256 checksums.

.DESCRIPTION
Builds all 14 binaries for each requested target and packages them into pillar
bundles. Investigator bundles contain no operate binaries. An SPDX 2.3 SBOM is
included in every archive. Optional signing is delegated to an external tool via
-signingTool/-signingArguments (use {file} as the archive placeholder).

.PARAMETER Version
Version string injected into binaries via -ldflags (default 1.0.0).

.PARAMETER OutDir
Output directory (default ./dist).

.PARAMETER SigningTool
Optional executable used to sign each archive.

.PARAMETER SigningArguments
Arguments passed to the signing tool; {file} is replaced with the archive path.

.PARAMETER RequireSigning
Fail if no signing tool is configured.

.PARAMETER SourceDateEpoch
Optional Unix epoch seconds used for deterministic SBOM/archive timestamps.
#>
param(
    [string]$Version = "1.0.0",
    [string]$OutDir = "dist",
    [string]$SigningTool = "",
    [string[]]$SigningArguments = @(),
    [switch]$RequireSigning,
    [string]$SourceDateEpoch = ""
)

$ErrorActionPreference = "Stop"
if ($RequireSigning -and [string]::IsNullOrWhiteSpace($SigningTool)) {
    throw "-RequireSigning was specified but -SigningTool is empty"
}
$epochText = if ($SourceDateEpoch) { $SourceDateEpoch } else { $env:SOURCE_DATE_EPOCH }
$zipTimestamp = [DateTimeOffset]::UtcNow.UtcDateTime
if (-not [string]::IsNullOrWhiteSpace($epochText)) {
    $epoch = [long]::Parse($epochText)
    $zipTimestamp = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
}
$createdTimestamp = $zipTimestamp.ToString("yyyy-MM-ddTHH:mm:ssZ")

function New-ReleaseZip {
    param([string]$StageDir, [string]$ArchivePath, [bool]$UnixModes, [DateTime]$Timestamp)
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path $ArchivePath) { Remove-Item $ArchivePath -Force }
    $base = (Resolve-Path $StageDir).Path
    $zip = [System.IO.Compression.ZipFile]::Open($ArchivePath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        Get-ChildItem -Path $base -Recurse -File | Sort-Object FullName | ForEach-Object {
            $rel = $_.FullName.Substring($base.Length + 1).Replace('\', '/')
            $entry = $zip.CreateEntry($rel)
            $entry.LastWriteTime = $Timestamp
            $out = $entry.Open()
            $in = [System.IO.File]::OpenRead($_.FullName)
            try { $in.CopyTo($out) } finally { $out.Dispose(); $in.Dispose() }
            if ($UnixModes) {
                $isBinary = ($_.Name -like 'adioe-*' -and $_.Extension -eq '')
                $mode = if ($isBinary) { 0x81ED } else { 0x81A4 }
                $entry.ExternalAttributes = [int]($mode -shl 16)
            }
        }
    } finally {
        $zip.Dispose()
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$go = "go"
if (Test-Path "C:\Program Files\Go\bin\go.exe") { $go = "C:\Program Files\Go\bin\go.exe" }

$targets = @(
    @{ OS = "windows"; Arch = "amd64"; Ext = ".exe" },
    @{ OS = "windows"; Arch = "arm64"; Ext = ".exe" },
    @{ OS = "linux";   Arch = "amd64"; Ext = "" },
    @{ OS = "linux";   Arch = "arm64"; Ext = "" },
    @{ OS = "darwin";  Arch = "amd64"; Ext = "" },
    @{ OS = "darwin";  Arch = "arm64"; Ext = "" }
)

$bundles = @{
    "Investigate" = @("adioe-workspace","adioe-adforensics","adioe-reghive","adioe-ticketkit","adioe-adsnap","adioe-netenum","adioe-capscope")
    "Operate"     = @("adioe-workspace","adioe-ticketkit","adioe-kerbops","adioe-adops","adioe-adcsops","adioe-winops","adioe-relayops")
    "Emulate"     = @("adioe-workspace","adioe-ticketkit","adioe-decoy","adioe-scenarios")
    "Suite"       = @()
}

$allCmds = @(Get-ChildItem (Join-Path $repoRoot "cmd") -Directory | ForEach-Object { $_.Name } | Sort-Object)
if ($allCmds.Count -ne 14) { throw "expected 14 command directories, found $($allCmds.Count)" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$env:CGO_ENABLED = "0"

# Generate one SPDX 2.3 document for the module dependency graph.
$moduleLines = & $go list -m -f '{{.Path}}|{{.Version}}|{{.Dir}}|{{.GoMod}}|{{if .Replace}}{{.Replace.Path}}|{{.Replace.Version}}|{{.Replace.Dir}}{{end}}' all
$packages = @(
    [ordered]@{
        SPDXID = "SPDXRef-Package-ADIOE"
        name = "AD-IOE"
        versionInfo = $Version
        downloadLocation = "NOASSERTION"
        filesAnalyzed = $false
        licenseConcluded = "MIT"
        licenseDeclared = "MIT"
        copyrightText = "Copyright (c) 2026 AD-IOE contributors"
    }
)
$relationships = @([ordered]@{ spdxElementId = "SPDXRef-DOCUMENT"; relationshipType = "DESCRIBES"; relatedSpdxElement = "SPDXRef-Package-ADIOE" })
$i = 0
foreach ($line in $moduleLines) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $parts = $line -split '\|', 7
    if ($parts.Count -lt 2) { continue }
    $modulePath = $parts[0]
    if ($modulePath -eq "github.com/Ganron007/AD-IOE") { continue }
    $i++
    $id = "SPDXRef-Package-$i"
    $rawVersion = $parts[1]
    $hasReplacement = $parts.Count -ge 7 -and -not [string]::IsNullOrWhiteSpace($parts[4])
    $isLocal = [string]::IsNullOrWhiteSpace($rawVersion) -or $rawVersion -eq "(local)" -or $hasReplacement
    $pkg = [ordered]@{
        SPDXID = $id
        name = $modulePath
        filesAnalyzed = $false
        licenseConcluded = "NOASSERTION"
        licenseDeclared = "NOASSERTION"
        copyrightText = "NOASSERTION"
    }
    if ($isLocal) {
        $pkg.versionInfo = "NOASSERTION"
        $pkg.downloadLocation = "NOASSERTION"
    } else {
        $pkg.versionInfo = $rawVersion
        $pkg.downloadLocation = "https://pkg.go.dev/$modulePath@$rawVersion"
        $pkg.externalRefs = @([ordered]@{ referenceCategory = "PACKAGE-MANAGER"; referenceType = "purl"; referenceLocator = "pkg:golang/$modulePath@$rawVersion" })
    }
    $packages += $pkg
    $relationships += [ordered]@{ spdxElementId = "SPDXRef-Package-ADIOE"; relationshipType = "CONTAINS"; relatedSpdxElement = $id }
}
$sbom = [ordered]@{
    spdxVersion = "SPDX-2.3"
    dataLicense = "CC0-1.0"
    SPDXID = "SPDXRef-DOCUMENT"
    name = "ADIOE-$Version"
    documentNamespace = "https://spdx.org/spdxdocs/ADIOE-$Version"
    creationInfo = [ordered]@{ creators = @("Tool: ADIOE-build-release.ps1"); created = $createdTimestamp }
    packages = $packages
    relationships = $relationships
}
$sbomPath = Join-Path $OutDir "SBOM.spdx.json"
$sbom | ConvertTo-Json -Depth 20 | Set-Content -Path $sbomPath -Encoding utf8NoBOM

$sums = @()
$oldGOOS = $env:GOOS
$oldGOARCH = $env:GOARCH
try {
    foreach ($t in $targets) {
        $buildDir = Join-Path $OutDir "build-$($t.OS)-$($t.Arch)"
        New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
        $env:GOOS = $t.OS
        $env:GOARCH = $t.Arch
        foreach ($cmd in $allCmds) {
            $exe = Join-Path $buildDir ($cmd + $t.Ext)
            & $go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/Ganron007/AD-IOE/internal/cli.Version=$Version" -o $exe "./cmd/$cmd"
            if ($LASTEXITCODE -ne 0) { throw "build failed for $cmd ($($t.OS)/$($t.Arch))" }
        }
        foreach ($name in $bundles.Keys) {
            $files = if ($name -eq "Suite") { $allCmds } else { $bundles[$name] }
            $stage = Join-Path $OutDir "stage-$name-$($t.OS)-$($t.Arch)"
            New-Item -ItemType Directory -Force -Path $stage | Out-Null
            foreach ($f in $files) {
                $src = Join-Path $buildDir ($f + $t.Ext)
                if (-not (Test-Path $src)) { throw "missing built binary $src" }
                Copy-Item $src $stage
            }
            Copy-Item (Join-Path $repoRoot "README.md") $stage
            Copy-Item (Join-Path $repoRoot "LICENSE") $stage
            Copy-Item (Join-Path $repoRoot "THIRD_PARTY_NOTICES.md") $stage
            Copy-Item (Join-Path $repoRoot "third_party/manticore/LICENSE") (Join-Path $stage "Manticore-LICENSE.txt")
            Copy-Item (Join-Path $repoRoot "third_party/licenses/winacl-LICENSE.txt") (Join-Path $stage "winacl-LICENSE.txt")
            if ($name -eq "Emulate" -or $name -eq "Suite") {
                Copy-Item (Join-Path $repoRoot "scenario-lib") $stage -Recurse
                Copy-Item (Join-Path $repoRoot "examples") $stage -Recurse
            }
            Copy-Item $sbomPath (Join-Path $stage "SBOM.spdx.json")
            $archive = Join-Path $OutDir ("ADIOE-{0}-{1}-{2}-{3}.zip" -f $name, $Version, $t.OS, $t.Arch)
            New-ReleaseZip -StageDir $stage -ArchivePath $archive -UnixModes ($t.OS -ne "windows") -Timestamp $zipTimestamp
            if ($SigningTool) {
                $resolvedArgs = @($SigningArguments | ForEach-Object { $_.Replace("{file}", $archive) })
                & $SigningTool @resolvedArgs
                if ($LASTEXITCODE -ne 0) { throw "signing failed for $archive" }
            }
            $hash = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
            $sums += "$hash  $(Split-Path -Leaf $archive)"
            Remove-Item -Recurse -Force $stage
        }
        Remove-Item -Recurse -Force $buildDir
    }
} finally {
    $env:GOOS = $oldGOOS
    $env:GOARCH = $oldGOARCH
}

$sbomHash = (Get-FileHash $sbomPath -Algorithm SHA256).Hash.ToLower()
$sums += "$sbomHash  $(Split-Path -Leaf $sbomPath)"
$sums = @($sums | Sort-Object)
$sumFile = Join-Path $OutDir "SHA256SUMS.txt"
Set-Content -Path $sumFile -Value ($sums -join "`n") -Encoding ascii
Write-Host "Release bundles, SBOM and checksums written to $OutDir"
