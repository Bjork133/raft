<#
.SYNOPSIS
    Builds the Windows artifacts for RAFT: the CLI (raft.exe) and the GUI installer.

.DESCRIPTION
    Run this on Windows (PowerShell 5.1+ or PowerShell 7+) with Rust, Node.js and the
    Microsoft C++ Build Tools installed. The script (optionally) clones the source,
    runs the core tests, builds the CLI, then runs `npm run tauri build` to produce the
    desktop installers, and copies everything into an output folder.

.EXAMPLE
    .\build-windows.ps1
    Clones https://github.com/Bjork133/raft.git (branch main) and builds into .\dist.

.EXAMPLE
    .\build-windows.ps1 -SourceDir C:\src\raft-rust-src -SkipTests
    Builds from an existing checkout without running the core tests.
#>
[CmdletBinding()]
param(
    [string]$RepoUrl = "https://github.com/Bjork133/raft.git",
    [string]$Ref = "main",
    [string]$SourceDir,
    [string]$WorkDir = (Join-Path $PSScriptRoot "work"),
    [string]$OutDir = (Join-Path $PSScriptRoot "dist"),
    [switch]$SkipTests,
    [switch]$NoZip
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Command,
        [Parameter(ValueFromRemainingArguments)][string[]]$Arguments
    )
    Write-Host "    $Command $($Arguments -join ' ')" -ForegroundColor DarkGray
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $Command $($Arguments -join ' ')"
    }
}

function Assert-Command {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Hint
    )
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "'$Name' not found. $Hint"
    }
}

Write-Step "Checking prerequisites"
Assert-Command -Name "cargo" -Hint "Install Rust via rustup: https://rustup.rs/"
Assert-Command -Name "node"  -Hint "Install Node.js LTS: https://nodejs.org/"
Assert-Command -Name "npm"   -Hint "Install Node.js LTS (npm ships with it): https://nodejs.org/"

if (Get-Command "rustup" -ErrorAction SilentlyContinue) {
    $targets = (& rustup target list --installed 2>$null)
    if ($targets -notmatch "x86_64-pc-windows-msvc") {
        Write-Warning "Rust target x86_64-pc-windows-msvc is not installed. Run: rustup target add x86_64-pc-windows-msvc"
    }
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $hasVcTools = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $hasVcTools) {
        Write-Warning "Microsoft C++ Build Tools (VC.Tools.x86.x64) were not found. Install them: https://visualstudio.microsoft.com/visual-cpp-build-tools/"
    }
} else {
    Write-Warning "vswhere.exe not found. Make sure the Microsoft C++ Build Tools are installed."
}

Write-Step "Resolving source tree"
if ($SourceDir) {
    $repoRoot = (Resolve-Path $SourceDir).Path
    if (-not (Test-Path (Join-Path $repoRoot "Cargo.toml"))) {
        throw "'$repoRoot' does not look like the RAFT workspace (no Cargo.toml)."
    }
    Write-Host "    Using existing checkout: $repoRoot"
} else {
    Assert-Command -Name "git" -Hint "Install Git: https://git-scm.com/"
    $repoRoot = Join-Path $WorkDir "raft"
    if (Test-Path $repoRoot) {
        Remove-Item -Recurse -Force $repoRoot
    }
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    Invoke-Native -Command "git" -Arguments @("clone", "--branch", $Ref, "--depth", "1", $RepoUrl, $repoRoot)
}

$guiDir    = Join-Path $repoRoot "crates\raft-gui"
$targetDir = Join-Path $repoRoot "target\release"
$version   = (Get-Content (Join-Path $guiDir "tauri.conf.json") -Raw | ConvertFrom-Json).version
Write-Host "    Source:  $repoRoot"
Write-Host "    Version: $version"

if (-not $SkipTests) {
    Write-Step "Running raft-core tests"
    Push-Location $repoRoot
    try { Invoke-Native -Command "cargo" -Arguments @("test", "-p", "raft-core", "--lib") }
    finally { Pop-Location }
}

Write-Step "Building CLI"
Push-Location $repoRoot
try { Invoke-Native -Command "cargo" -Arguments @("build", "--release", "-p", "raft-cli") }
finally { Pop-Location }

Write-Step "Building desktop application (installer)"
Push-Location $guiDir
try {
    Invoke-Native -Command "npm" -Arguments @("ci", "--no-audit", "--no-fund")
    Invoke-Native -Command "npm" -Arguments @("run", "tauri", "build")
}
finally { Pop-Location }

Write-Step "Collecting artifacts"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$cliExe = Join-Path $targetDir "raft.exe"
if (-not (Test-Path $cliExe)) { throw "CLI binary not found: $cliExe" }
Copy-Item $cliExe -Destination $OutDir -Force
Write-Host "    raft.exe"

$bundleDir = Join-Path $targetDir "bundle"
$installers = @()
if (Test-Path $bundleDir) {
    $installers = @(Get-ChildItem -Path $bundleDir -Recurse -Include *.msi, *.exe -File |
        Where-Object { $_.Name -ne "raft.exe" })
}
if ($installers.Count -eq 0) {
    Write-Warning "No installers found under $bundleDir. The GUI step may have failed to bundle."
} else {
    foreach ($installer in $installers) {
        Copy-Item $installer.FullName -Destination $OutDir -Force
        Write-Host "    $($installer.Name)"
    }
}

if (-not $NoZip) {
    Write-Step "Creating archive"
    $zipPath = Join-Path $OutDir "raft-windows-$version.zip"
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    $toZip = @(Get-ChildItem -Path $OutDir -File | Where-Object { $_.Extension -ne ".zip" })
    Compress-Archive -Path $toZip.FullName -DestinationPath $zipPath
    Write-Host "    $zipPath"
}

Write-Step "Done"
Write-Host "Artifacts are in: $OutDir" -ForegroundColor Green
Get-ChildItem $OutDir -File | Select-Object Name, @{N = "Size"; E = { "{0:N1} MB" -f ($_.Length / 1MB) } } | Format-Table -AutoSize
