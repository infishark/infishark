param([Parameter(Mandatory=$true)][string]$Executable)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('infishark-installer-tests-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$originalDest = $env:INFISHARK_BIN_DIR
try {
    $package = Join-Path $tmp 'package.zip'
    Compress-Archive -LiteralPath $Executable -DestinationPath $package
    $packageBytes = [IO.File]::ReadAllBytes($package)
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
    $targets = @('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu', 'x86_64-apple-darwin', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc')
    $manifestText = "infishark-cli-release 1`nversion 0.3.2`nrevision 1`n"
    foreach ($target in $targets) { $manifestText += "asset $target $hash $($packageBytes.Length)`n" }
    function Invoke-WebRequest {
        param([string]$Uri, [string]$OutFile, [string]$Method, [switch]$UseBasicParsing, [int]$TimeoutSec, [string]$UserAgent)
        $global:InfiSharkInstallerRequests += $Uri
        if ($Uri.EndsWith('/cli/latest.txt')) {
            if ($global:InfiSharkInstallerCase -in @('github-fallback', 'both-unavailable', 'github-no-checksum')) { throw 'Fixture unavailable' }
            $body = $manifestText
            switch ($global:InfiSharkInstallerCase) {
                'invalid-manifest' { $body = $body.Replace('0.3.2', '../0.3.2') }
                'duplicate-target' { $body = $body.Replace($targets[4], $targets[0]) }
                'incomplete-release' { $body = ($body.TrimEnd("`n") -split "`n" | Select-Object -SkipLast 1) -join "`n" }
                'wrong-size' { $body = $body.Replace(" $($packageBytes.Length)`n", " $($packageBytes.Length + 1)`n") }
            }
            [IO.File]::WriteAllText($OutFile, $body); return
        }
        if ($Uri.EndsWith('/releases/latest')) {
            if ($global:InfiSharkInstallerCase -eq 'both-unavailable') { throw 'Fixture unavailable' }
            if ($global:InfiSharkInstallerShape -eq 'ps51') { return [pscustomobject]@{BaseResponse=[pscustomobject]@{ResponseUri=[uri]'https://github.com/infishark/infishark/releases/tag/v0.3.2'}} }
            return [pscustomobject]@{BaseResponse=[pscustomobject]@{RequestMessage=[pscustomobject]@{RequestUri=[uri]'https://github.com/infishark/infishark/releases/tag/v0.3.2'}}}
        }
        if ($Uri.EndsWith('/SHA256SUMS')) {
            $body = "$hash  infishark-x86_64-pc-windows-msvc.zip`n"
            if ($global:InfiSharkInstallerCase -eq 'github-no-checksum') { $body = '' }
            [IO.File]::WriteAllText($OutFile, $body); return
        }
        if ($Uri -notmatch '/v0\.3\.2/r1/infishark-' -and $Uri -notmatch '/releases/download/v0\.3\.2/infishark-') { throw "Unexpected URL $Uri" }
        if ($global:InfiSharkInstallerCase -eq 'asset-unavailable') { throw 'Fixture unavailable' }
        $body = $packageBytes.Clone()
        if ($global:InfiSharkInstallerCase -eq 'corrupt-archive') { $body[$body.Length - 1] = $body[$body.Length - 1] -bxor 1 }
        [IO.File]::WriteAllBytes($OutFile, $body)
    }
    foreach ($global:InfiSharkInstallerShape in @('ps51', 'ps7')) {
        foreach ($global:InfiSharkInstallerCase in @('r2', 'github-fallback', 'corrupt-archive', 'invalid-manifest', 'duplicate-target', 'incomplete-release', 'wrong-size', 'asset-unavailable', 'both-unavailable', 'github-no-checksum')) {
            $global:InfiSharkInstallerRequests = @()
            $env:INFISHARK_BIN_DIR = Join-Path $tmp ($global:InfiSharkInstallerShape + '-' + $global:InfiSharkInstallerCase)
            New-Item -ItemType Directory -Path $env:INFISHARK_BIN_DIR | Out-Null
            $installed = Join-Path $env:INFISHARK_BIN_DIR 'infishark.exe'
            [IO.File]::WriteAllText($installed, 'previous executable')
            $success = $false
            try { & (Join-Path $root 'install.ps1'); $success = $true } catch {
                if ($global:InfiSharkInstallerCase -in @('r2', 'github-fallback')) { throw }
            }
            $expected = $global:InfiSharkInstallerCase -in @('r2', 'github-fallback')
            if ($success -ne $expected) { throw "Unexpected result: $global:InfiSharkInstallerShape $global:InfiSharkInstallerCase" }
            if ($expected) {
                if ((Get-FileHash -LiteralPath $installed).Hash -ne (Get-FileHash -LiteralPath $Executable).Hash) { throw 'Installed executable mismatch' }
                & $installed --version
                if ($LASTEXITCODE -ne 0) { throw 'Installed CLI failed' }
            } elseif ([IO.File]::ReadAllText($installed) -ne 'previous executable') { throw 'Failed install changed the previous executable' }
            if ($global:InfiSharkInstallerCase -notin @('github-fallback', 'both-unavailable', 'github-no-checksum') -and ($global:InfiSharkInstallerRequests | Where-Object { $_ -match 'github.com' })) { throw 'Unexpected GitHub request' }
            Write-Host "Passed: $global:InfiSharkInstallerShape $global:InfiSharkInstallerCase"
        }
    }
} finally {
    Remove-Variable -Name InfiSharkInstallerCase,InfiSharkInstallerShape,InfiSharkInstallerRequests -Scope Global -ErrorAction SilentlyContinue
    $env:INFISHARK_BIN_DIR = $originalDest
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
