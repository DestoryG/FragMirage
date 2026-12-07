<#
.SYNOPSIS
    Builds, tests, and packages FragMirage (Daemon + App + Seed Rules + WinDivert runtime) for win-x64.
#>
[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = "dist\win-x64",
    [string]$ReleaseVersion = "",
    [switch]$SelfContained
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "==> [1/5] Building FragMirage.sln ($Configuration, -warnaserror)..." -ForegroundColor Cyan
    dotnet build FragMirage.sln -c $Configuration -warnaserror
    if ($LASTEXITCODE -ne 0) { throw "Build failed." }

    Write-Host "==> [2/5] Running unit and integration tests..." -ForegroundColor Cyan
    dotnet test FragMirage.sln -c $Configuration --no-build
    if ($LASTEXITCODE -ne 0) { throw "Tests failed." }

    $FullOutput = Join-Path $RepoRoot $OutputDir
    if (Test-Path $FullOutput) {
        Get-ChildItem -Path $FullOutput -Force | Where-Object { $_.Name -ne "WinDivert64.sys" } | ForEach-Object {
            Remove-Item -Path $_.FullName -Recurse -Force
        }
    }
    New-Item -ItemType Directory -Path $FullOutput -Force | Out-Null

    $SelfContainedArg = if ($SelfContained) { "true" } else { "false" }

    # Default to nightly-<shortSha> unless an explicit -ReleaseVersion (e.g. 1.0.2 or v1.0.2) is provided
    $VersionProps = @()
    if (-not [string]::IsNullOrWhiteSpace($ReleaseVersion)) {
        $CleanVer = $ReleaseVersion.Trim().TrimStart('v', 'V')
        $VersionProps += "-p:Version=$CleanVer"
        $VersionProps += "-p:InformationalVersion=$CleanVer"
        Write-Host "==> Packaging Release version: v$CleanVer" -ForegroundColor Green
    } else {
        $ShortSha = "local"
        try {
            $shaOut = (git rev-parse --short HEAD 2>$null)
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($shaOut)) {
                $ShortSha = $shaOut.Trim()
            }
        } catch {}
        $NightlyVer = "nightly-$ShortSha"
        $VersionProps += "-p:InformationalVersion=$NightlyVer"
        Write-Host "==> Packaging Nightly version: $NightlyVer" -ForegroundColor Yellow
    }

    Write-Host "==> [3/5] Publishing FragMirage.Daemon ($Runtime)..." -ForegroundColor Cyan
    dotnet publish src\FragMirage.Daemon\FragMirage.Daemon.csproj `
        -c $Configuration -r $Runtime --self-contained $SelfContainedArg `
        @VersionProps `
        -o $FullOutput
    if ($LASTEXITCODE -ne 0) { throw "Daemon publish failed." }

    Write-Host "==> [4/5] Publishing FragMirage.App ($Runtime)..." -ForegroundColor Cyan
    dotnet publish src\FragMirage.App\FragMirage.App.csproj `
        -c $Configuration -r $Runtime --self-contained $SelfContainedArg `
        @VersionProps `
        -o $FullOutput
    if ($LASTEXITCODE -ne 0) { throw "App publish failed." }

    Write-Host "==> [5/5] Copying seed builtin rules and verifying WinDivert native binaries..." -ForegroundColor Cyan
    $RulesTarget = Join-Path $FullOutput "rules\builtin"
    New-Item -ItemType Directory -Path $RulesTarget -Force | Out-Null
    Copy-Item -Path "assets\rules\builtin\rule_*.json" -Destination $RulesTarget -Force

    $PoolsTarget = Join-Path $FullOutput "pools"
    New-Item -ItemType Directory -Path $PoolsTarget -Force | Out-Null
    Copy-Item -Path "assets\pools\*.json" -Destination $PoolsTarget -Force

    # Native.WinDivert (NuGet) automatically deploys WinDivert.dll & WinDivert64.sys for win-x64
    $WinDivertDll = Join-Path $FullOutput "WinDivert.dll"
    $WinDivertSys = Join-Path $FullOutput "WinDivert64.sys"
    if ((Test-Path $WinDivertDll) -and (Test-Path $WinDivertSys)) {
        Write-Host "    Verified WinDivert.dll and WinDivert64.sys (from Native.WinDivert NuGet)." -ForegroundColor Green
    } else {
        Write-Warning "WinDivert.dll or WinDivert64.sys not found in '$FullOutput'. Check Native.WinDivert NuGet restore."
    }

    Write-Host "==> Release package ready at: $FullOutput" -ForegroundColor Green
}
finally {
    Pop-Location
}
