# InfiShark CLI installer for Windows.
# irm https://cdn.infishark.com/install.ps1 | iex
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$repo = 'infishark/infishark'
$cdn = 'https://cdn.infishark.com'
$target = 'x86_64-pc-windows-msvc'
$dest = if ($env:INFISHARK_BIN_DIR) { $env:INFISHARK_BIN_DIR } else { Join-Path $env:USERPROFILE '.infishark\bin' }
$bin = Join-Path $dest 'infishark.exe'
$targets = @('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu', 'x86_64-apple-darwin', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc')

function Say([string]$message) { Write-Host "==> $message" -ForegroundColor Cyan }
function Warn([string]$message) { Write-Host "note: $message" -ForegroundColor Yellow }
function Get-WebFile([string]$url, [string]$path) {
    if (-not $url.StartsWith('https://', [StringComparison]::Ordinal)) { throw 'Release downloads require HTTPS.' }
    Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -TimeoutSec 180 -UserAgent 'infishark-installer/1' | Out-Null
}
function Read-ReleaseManifest([string]$text) {
    if ($text.Length -gt 16384 -or $text -match '[^\x00-\x7f]') { throw 'Invalid R2 release manifest.' }
    $lines = @($text.TrimEnd("`r", "`n") -split '\r?\n')
    if ($lines.Count -ne 8 -or $lines[0] -cne 'infishark-cli-release 1') { throw 'Unknown release manifest format.' }
    if ($lines[1] -cnotmatch '^version ((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$') { throw 'Invalid release version.' }
    $version = $Matches[1]
    if ($lines[2] -cnotmatch '^revision ([1-9][0-9]*)$') { throw 'Invalid distribution revision.' }
    $revision = [uint32]$Matches[1]
    $assets = @{}
    foreach ($line in $lines[3..7]) {
        if ($line -cnotmatch '^asset ([a-z0-9_-]+) ([0-9a-f]{64}) ([1-9][0-9]*)$') { throw 'Invalid release asset.' }
        $assetTarget = $Matches[1]; $digest = $Matches[2]; $size = [uint64]$Matches[3]
        if ($targets -cnotcontains $assetTarget -or $assets.ContainsKey($assetTarget) -or $size -gt 268435456) { throw 'Invalid release asset.' }
        $assets[$assetTarget] = @{ Sha256 = $digest; Size = $size }
    }
    return @{ Version = $version; Revision = $revision; Assets = $assets }
}
function Resolve-GitHubTag {
    $response = Invoke-WebRequest -Uri "https://github.com/$repo/releases/latest" -Method Head -UseBasicParsing -TimeoutSec 30
    $releaseUri = $null
    $baseProperty = $response.PSObject.Properties['BaseResponse']
    if ($baseProperty -and $baseProperty.Value) {
        $uriProperty = $baseProperty.Value.PSObject.Properties['ResponseUri']
        if ($uriProperty) { $releaseUri = $uriProperty.Value } else {
            $requestProperty = $baseProperty.Value.PSObject.Properties['RequestMessage']
            if ($requestProperty -and $requestProperty.Value) {
                $requestUriProperty = $requestProperty.Value.PSObject.Properties['RequestUri']
                if ($requestUriProperty) { $releaseUri = $requestUriProperty.Value }
            }
        }
    }
    $prefix = "https://github.com/$repo/releases/tag/"
    if ($releaseUri -isnot [uri] -or -not $releaseUri.AbsoluteUri.StartsWith($prefix, [StringComparison]::Ordinal)) { throw 'Unexpected GitHub release URL.' }
    $tag = $releaseUri.AbsoluteUri.Substring($prefix.Length)
    if ($tag -cnotmatch '^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$') { throw 'Invalid GitHub release tag.' }
    return $tag
}

if (-not [Environment]::Is64BitOperatingSystem) { throw 'The prebuilt Windows CLI requires a 64-bit operating system.' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('infishark-install-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$staged = $null
try {
    $manifestPath = Join-Path $tmp 'latest.txt'
    $manifestAvailable = $false
    try { Get-WebFile "$cdn/cli/latest.txt" $manifestPath; $manifestAvailable = $true } catch {
        Warn 'R2 release lookup unavailable; using GitHub. This release uses the updater published on GitHub.'
    }
    $name = "infishark-$target.zip"
    if ($manifestAvailable) {
        $manifest = Read-ReleaseManifest ([IO.File]::ReadAllText($manifestPath))
        $version = $manifest.Version; $revision = $manifest.Revision
        $digest = $manifest.Assets[$target].Sha256; $expectedSize = $manifest.Assets[$target].Size
        $url = "$cdn/cli/releases/v$version/r$revision/$name"
        Say "Installing InfiShark v$version from R2 (distribution revision $revision, $target)"
    } else {
        $tag = Resolve-GitHubTag
        $base = "https://github.com/$repo/releases/download/$tag"
        $sumsPath = Join-Path $tmp 'SHA256SUMS'
        Get-WebFile "$base/SHA256SUMS" $sumsPath
        if ((Get-Item -LiteralPath $sumsPath).Length -gt 65536) { throw 'Release checksum file is too large.' }
        $hashes = @(Get-Content -LiteralPath $sumsPath | ForEach-Object {
            if ($_ -cmatch ('^([0-9a-f]{64})\s+\*?' + [regex]::Escape($name) + '$')) { $Matches[1] }
        })
        if ($hashes.Count -ne 1) { throw 'Missing or invalid GitHub checksum.' }
        $digest = $hashes[0]; $expectedSize = $null
        $url = "$base/$name"
        Say "Installing InfiShark $tag from GitHub ($target)"
    }
    $zip = Join-Path $tmp $name
    Get-WebFile $url $zip
    $size = (Get-Item -LiteralPath $zip).Length
    if ($size -le 0 -or $size -gt 268435456 -or ($null -ne $expectedSize -and $size -ne $expectedSize)) { throw 'Archive size does not match; installation stopped.' }
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) { throw 'Archive checksum does not match; installation stopped.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entries = @($archive.Entries | Where-Object { $_.FullName -ceq 'infishark.exe' })
        if ($entries.Count -ne 1 -or $entries[0].Length -le 0 -or $entries[0].Length -gt 268435456) { throw 'Archive has no unique CLI executable.' }
        $exe = Join-Path $tmp 'infishark.exe'
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $exe, $false)
    } finally { $archive.Dispose() }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    $staged = Join-Path $dest ('.infishark-install-' + [guid]::NewGuid().ToString('n') + '.exe')
    Copy-Item -LiteralPath $exe -Destination $staged
    if (Test-Path -LiteralPath $bin) { [IO.File]::Replace($staged, $bin, [NullString]::Value) } else { [IO.File]::Move($staged, $bin) }
    $staged = $null
} finally {
    if ($staged -and (Test-Path -LiteralPath $staged)) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Say "Installed InfiShark to $bin"
if (";$env:Path;" -notlike "*;$dest;*") { Warn "Add the CLI directory to your user PATH: $dest" }
Say 'Done. Run: infishark ports'
