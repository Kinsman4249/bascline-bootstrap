#requires -Version 5.1
# Copyright (c) 2026 Ethan Antonio. All rights reserved. Licensed under the LICENSE file.
<#
.SYNOPSIS
  Downloads every Bascline script from the (private) repo so you can run Harden-Windows.ps1
  and its helpers from a single iex command.

  By default scripts are written to %LOCALAPPDATA%\Bascline (safe to run from an admin prompt
  or System32). Pass -OutDir to choose a different folder. After downloading, Harden-Windows.ps1
  is launched automatically (elevated) and the GitHub CLI sign-in is cleaned up.

  Bootstrap pulls the whole script set - not just the main hardening script - so the helper
  scripts (TelemetryGuard, Install-Updates, Undo-Hardening) land too.

  Two ways to authenticate against the private repo:
    1. DEVICE FLOW (recommended): uses the GitHub CLI (installed automatically via winget if
       missing) and `gh auth login --web`, which prints a one-time code you approve at
       https://github.com/login/device on the device of your choice (works with passkeys/2FA).
       No token is ever stored in a file or in this script.
    2. PAT FALLBACK: set $env:BASCLINE_TOKEN to a read-only personal access token scoped to the
       repo (Contents:Read). Used only when the GitHub CLI is unavailable.

  This file is meant to live in a PUBLIC repo (or gist) so `irm raw.githubusercontent.com`
  can fetch it without authentication. It never writes credentials to disk.

.EXAMPLE
  iex (irm https://raw.githubusercontent.com/<PUBLIC_OWNER>/<PUBLIC_REPO>/main/bootstrap.ps1)

.NOTES
  - Can be run from a normal (non-admin) PowerShell. The script relaunches itself elevated,
    downloads the scripts, and then exits so scripts land in %LOCALAPPDATA%\Bascline regardless
    of where you launched it. Accept the UAC prompt. Pass -NoElevate to suppress auto-elevation.
  - Requires an internet connection and (for device flow) the GitHub CLI.
  - Downloads into %LOCALAPPDATA%\Bascline by default (override with -OutDir).
  - Signs you out of the GitHub CLI when done (pass -NoSignOut to stay signed in).
  - Launches Harden-Windows.ps1 automatically (elevated) after the download.
  - Interactive menu: 1 = Run once (harden then clean up), 2 = Revert (undo then clean up).
    After a hardening pass it also asks which mode to run
    (1 Consumer / 2 SMB / 3 Enterprise / 4 Paranoid). Pass -RunOnce / -Undo to skip the action
    menu, and -Consumer / -Enterprise / -Paranoid to skip the mode prompt. A hidden -NormalInstall
    flag forces a full install with all helper scripts left in place (testing only - not shown in
    the menu and to be removed).
#>

[CmdletBinding()]
param(
    # Read-only PAT (Contents:Read) - only used if the GitHub CLI is unavailable.
    [string]$Token = $env:BASCLINE_TOKEN,
    # Owner/name of the private Bascline repo to pull from.
    [string]$Repo = 'Kinsman4249/bascline',
    # Branch to pull from.
    [string]$Branch = 'main',
    # Where to write the scripts. Defaults to a per-user staging folder under %LOCALAPPDATA% so
    # running this from an admin prompt (e.g. C:\Windows\System32) does not litter the system folder.
    [string]$OutDir = '',
    # Public URL of this bootstrap script. Used to self-reinvoke elevated when run as a normal user.
    # Only override this if you host the bootstrap somewhere other than this repo.
    [string]$SourceUrl = 'https://raw.githubusercontent.com/Kinsman4249/bascline-bootstrap/main/bootstrap.ps1',
    # Skip the automatic admin elevation (e.g. when you are already elevated or want to stay a user).
    [switch]$NoElevate,
    # Keep the GitHub CLI signed in after the download. By default the bootstrap signs you back
    # out once it is done (it only authenticated for the bootstrap).
    [switch]$NoSignOut,
    # Apply hardening once, then self-delete every Bascline script (backup kept). Passed to Harden-Windows.ps1.
    [switch]$RunOnce,
    # Undo all previous hardening, then self-delete every Bascline script. Passed to Undo-Hardening.ps1.
    [switch]$Undo,
    # Hardening mode: enterprise. Passed to Harden-Windows.ps1. Overrides the interactive mode prompt.
    [switch]$Enterprise,
    # Hardening mode: paranoid. Passed to Harden-Windows.ps1. Overrides the interactive mode prompt.
    [switch]$Paranoid,
    # Hardening mode: consumer (keeps MS accounts, asks which consumer apps to remove). Passed to Harden-Windows.ps1.
    [switch]$Consumer,
    # Full install with all helper scripts left in place. Hidden / testing only - not shown in the
    # interactive menu and slated for removal. Pass this to force a normal (non self-clean) install.
    [switch]$NormalInstall
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- action resolution
# The menu choices must survive the elevated relaunch. Because the script is fetched and run
# via `iex (irm <url>)`, trailing args would bind to Invoke-Expression, NOT to this param
# block. So the choices are handed to the elevated relaunch through environment variables,
# which child processes inherit: BASCLINE_ACTION (runonce / revert / normal) and
# BASCLINE_MODE (consumer / smb / enterprise / paranoid).
# Env vars only carry a choice when no explicit flag was passed (e.g. when the script was
# run with -File and a real -RunOnce/-Undo, a stale BASCLINE_ACTION must not override it).
if (-not $RunOnce -and -not $Undo -and -not $NormalInstall) {
    if ($env:BASCLINE_ACTION -eq 'runonce') { $RunOnce = $true }
    elseif ($env:BASCLINE_ACTION -eq 'revert') { $Undo = $true }
    elseif ($env:BASCLINE_ACTION -eq 'normal') { $NormalInstall = $true }
}

# Resolve the hardening mode. Used only when a hardening pass runs (run once / normal install).
# Values: consumer / smb (default) / enterprise / paranoid.
$Mode = ''
if ($env:BASCLINE_MODE -match '^(consumer|smb|enterprise|paranoid)$') { $Mode = $env:BASCLINE_MODE }
if ($Consumer)   { $Mode = 'consumer' }
if ($Enterprise) { $Mode = 'enterprise' }
if ($Paranoid)   { $Mode = 'paranoid' }

# ---------------------------------------------------------------- interactive menu
# Ask what to do unless a choice was already given (explicit flag or carried-over env var).
# 1 = Run once: harden + per-user settings once, then self-delete the scripts (backup kept).
# 2 = Revert: undo all previous hardening first, then self-delete the scripts.
# 7 = normal install: accepted but never listed (testing only, slated for removal). Choosing it
#     leaves both RunOnce/Undo false, so the normal hardener launch runs below.
if (-not $RunOnce -and -not $Undo -and -not $NormalInstall) {
    $choice = ''
    while ($choice -notin @('1','2','7')) {
        Write-Host ''
        Write-Host 'What would you like Bascline to do?' -ForegroundColor Cyan
        Write-Host '  1. Run once (harden, then clean up the scripts)'
        Write-Host '  2. Revert (undo previous hardening, then clean up)'
        $choice = Read-Host 'Choose 1 or 2'
    }
    if ($choice -eq '1') { $RunOnce = $true }
    elseif ($choice -eq '2') { $Undo = $true }
    # choice '7' -> normal install (no flag)
    Write-Host ''
}

# ---------------------------------------------------------------- mode selection
# For a hardening pass (run once or normal install), ask which mode to run. Revert has no mode
# (it undoes everything), so it is skipped there.
# 1 = Consumer (keeps MS accounts, asks which consumer apps to remove)
# 2 = SMB (client-safe default)
# 3 = Enterprise (hardened, nothing that breaks normal use)
# 4 = Paranoid (maximum cleanup, still a daily driver)
if (-not $Undo -and -not $Mode) {
    $modeChoice = ''
    while ($modeChoice -notin @('1','2','3','4')) {
        Write-Host ''
        Write-Host 'Which hardening mode?' -ForegroundColor Cyan
        Write-Host '  1. Consumer (keep MS accounts, choose what to remove)'
        Write-Host '  2. SMB (client-safe default)'
        Write-Host '  3. Enterprise (hardened, nothing that breaks normal use)'
        Write-Host '  4. Paranoid (maximum cleanup, still a daily driver)'
        $modeChoice = Read-Host 'Choose 1, 2, 3, or 4'
    }
    if ($modeChoice -eq '1') { $Mode = 'consumer' }
    elseif ($modeChoice -eq '3') { $Mode = 'enterprise' }
    elseif ($modeChoice -eq '4') { $Mode = 'paranoid' }
    else { $Mode = 'smb' }
    Write-Host ''
}

# ---------------------------------------------------------------- run as admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin -and -not $NoElevate) {
    # Stash the choices in env vars so the elevated relaunch (which re-fetches this same
    # script via iex irm) inherits them and skips both menus.
    if ($RunOnce) { $env:BASCLINE_ACTION = 'runonce' }
    elseif ($Undo) { $env:BASCLINE_ACTION = 'revert' }
    else { $env:BASCLINE_ACTION = 'normal' }
    if ($Mode) { $env:BASCLINE_MODE = $Mode }
    Write-Host 'Not running as Administrator. Re-launching elevated to bootstrap...' -ForegroundColor Cyan
    try {
        $quoted = "'" + $SourceUrl.Replace("'", "''") + "'"
        $cmd = 'iex (irm ' + $quoted + ')'
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-Command', $cmd)
    } catch {
        Write-Error "Could not elevate. Launch an elevated PowerShell and re-run this command, or pass -NoElevate: $($_.Exception.Message)"
    }
    exit
}

$Owner, $Name = $Repo.Split('/', 2)
if (-not $OutDir) {
    # Default to a per-user staging folder so an admin/CWD run does not touch System32 or the user dir.
    $OutDir = Join-Path ${env:LOCALAPPDATA} 'Bascline'
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

Write-Host "Bootstrapping Bascline ($Repo/$Branch) -> $OutDir" -ForegroundColor Cyan

# ---------------------------------------------------------------- auth via gh / device flow
$gh = Get-Command gh -EA SilentlyContinue
if (-not $gh) {
    # winget installs gh but a fresh shell (iex) may not have reloaded PATH, so also check the
    # standard install locations directly.
    $candidates = @(
        (Join-Path $env:ProgramFiles 'GitHub CLI\gh.exe'),
        (Join-Path ${env:LOCALAPPDATA} 'Programs\GitHub CLI\gh.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'GitHub CLI\gh.exe')
    )
    foreach ($c in $candidates) { if (Test-Path $c) { $gh = Get-Item $c; break } }
}
if (-not $gh) {
    Write-Host 'GitHub CLI not found. Installing it (winget) for device-flow authentication...' -ForegroundColor Yellow
    try {
        winget install --id GitHub.cli -e --accept-source-agreements --accept-package-agreements --disable-interactivity | Out-Host
    } catch {
        Write-Warning "winget install failed: $($_.Exception.Message)"
    }
    $gh = Get-Command gh -EA SilentlyContinue
    if (-not $gh) {
        foreach ($c in $candidates) { if (Test-Path $c) { $gh = Get-Item $c; break } }
    }
}
$ghPath = if ($gh -is [System.IO.FileInfo]) { $gh.FullName } elseif ($gh.Source) { $gh.Source } else { 'gh' }

if ($gh -and -not $Token) {
    # Make sure the CLI is authenticated. `--web` triggers device flow: it prints a one-time
    # code and a URL; approve it on any device (passkey/2FA works). Scope `repo` reads the
    # private repo. Non-interactive check first so an already-signed-in machine skips login.
    # NB: `gh auth status` writes to stderr and exits non-zero when signed out; under
    # $ErrorActionPreference='Stop' that surfaces as a NativeCommandError, so suppress it and
    # rely on $LASTEXITCODE to decide whether to prompt for login.
    try { & $ghPath auth status *> $null } catch { }
    if ($LASTEXITCODE -ne 0) {
        Write-Host ''
        Write-Host 'GitHub CLI needs to sign you in. A one-time code and a URL will be shown -' -ForegroundColor Cyan
        Write-Host 'open the URL, enter the code, and approve. Passkeys/2FA are supported.' -ForegroundColor Cyan
        Write-Host ''
        & $ghPath auth login --hostname github.com --git-protocol https --web --scopes repo
        if ($LASTEXITCODE -ne 0) { Write-Error 'GitHub CLI device-flow sign-in failed.' }
    }
}

# ---------------------------------------------------------------- enumerate + download
$targets = @()
try {
    if ($gh) {
        $treeJson = & $ghPath api "/repos/$Owner/$Name/git/trees/$Branch`?recursive=1"
        $tree = $treeJson | ConvertFrom-Json
        $targets = @($tree.tree | Where-Object { $_.type -eq 'blob' -and $_.path -like '*.ps1' -and $_.path -notlike '.*' })
        Write-Host '  authenticated via GitHub CLI' -ForegroundColor Green
    } else {
        # PAT fallback (no gh): drive the API with the token in the header.
        if (-not $Token) { Write-Error 'No GitHub CLI and no $env:BASCLINE_TOKEN set. Cannot read the private repo.' }
        $h = @{ Authorization = 'token ' + $Token }
        $tree = Invoke-RestMethod -Uri "https://api.github.com/repos/$Owner/$Name/git/trees/$Branch`?recursive=1" -Headers $h
        $targets = @($tree.tree | Where-Object { $_.type -eq 'blob' -and $_.path -like '*.ps1' -and $_.path -notlike '.*' })
        Write-Host '  authenticated via PAT' -ForegroundColor Green
    }
} catch {
    Write-Error "Could not list repo contents: $($_.Exception.Message)"
}

if ($targets.Count -eq 0) { Write-Error 'No .ps1 scripts found in the repo. Check repo/branch and auth scope.' }

$downloaded = 0
foreach ($t in $targets) {
    $rel = $t.path
    $dest = Join-Path $OutDir $rel
    try {
        if ($gh) {
            $meta = & $ghPath api "/repos/$Owner/$Name/contents/$rel`?ref=$Branch" | ConvertFrom-Json
            if ($meta.encoding -eq 'base64') {
                [IO.File]::WriteAllBytes($dest, [Convert]::FromBase64String($meta.content))
            } else {
                & $ghPath api "/repos/$Owner/$Name/contents/$rel`?ref=$Branch" -H 'Accept: application/vnd.github.raw' | Out-File -FilePath $dest -Encoding utf8
            }
        } else {
            $meta = Invoke-RestMethod -Uri "https://api.github.com/repos/$Owner/$Name/contents/$rel`?ref=$Branch" -Headers @{ Authorization = 'token ' + $Token }
            [IO.File]::WriteAllBytes($dest, [Convert]::FromBase64String($meta.content))
        }
        Write-Host "  got $rel" -ForegroundColor Green
        $downloaded++
    } catch {
        Write-Warning "  could not fetch $rel : $($_.Exception.Message)"
    }
}

Write-Host ''
if ($downloaded -eq 0) { Write-Error 'Nothing was downloaded. Re-check auth and repo access.' }

# Sign back out of the GitHub CLI by default: the bootstrap only authenticated to fetch the scripts.
if (-not $NoSignOut -and $gh -and -not $Token) {
    Write-Host 'Signing out of GitHub CLI...' -ForegroundColor Cyan
    try {
        & $ghPath auth logout --hostname github.com --yes *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host '  signed out of GitHub CLI - OAuth token revoked, device can no longer access this account.' -ForegroundColor Green
            Write-Host '  To also remove this device from github.com > Settings > Devices (optional, manual):' -ForegroundColor DarkGray
            Write-Host '    open https://github.com/settings/sessions and revoke this browser/device entry.' -ForegroundColor DarkGray
        } else {
            Write-Warning "  gh auth logout returned exit code $LASTEXITCODE."
        }
    } catch {
        Write-Warning "  could not sign out: $($_.Exception.Message)"
    }
}

Write-Host "Downloaded $downloaded script(s) to $OutDir" -ForegroundColor Cyan

# ---------------------------------------------------------------- run requested pass
# -RunOnce / -Undo are scripted passes: launch the relevant script elevated (its own -RunOnce
# flag self-deletes the scripts when done). With no flag (or -NormalInstall), launch the hardener
# normally. The hardening mode ($Mode) is passed to Harden-Windows.ps1 as -Consumer /
# -Enterprise / -Paranoid, or nothing for SMB (default).
$modeArgs = @()
if ($Mode -eq 'enterprise') { $modeArgs += '-Enterprise' }
elseif ($Mode -eq 'paranoid') { $modeArgs += '-Paranoid' }
elseif ($Mode -eq 'consumer') { $modeArgs += '-Consumer' }

if ($Undo) {
    $undo = Join-Path $OutDir 'Undo-Hardening.ps1'
    if (Test-Path $undo) {
        Write-Host 'Launching Undo-Hardening.ps1 -RunOnce (undoes, then self-deletes scripts)...' -ForegroundColor Cyan
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File',"`"$undo`"",'-RunOnce')
        } catch { Write-Warning "  could not launch Undo-Hardening.ps1: $($_.Exception.Message)" }
    } else {
        Write-Host ("  Undo-Hardening.ps1 not found at: {0}" -f $undo) -ForegroundColor Yellow
        Write-Host ("  run it manually from an ELEVATED prompt: powershell -ExecutionPolicy Bypass -File `"{0}`" -RunOnce" -f $undo) -ForegroundColor Yellow
    }
    Write-Host '  ...and harden again with:'
    Write-Host ("  powershell -ExecutionPolicy Bypass -File `"{0}`"" -f (Join-Path $OutDir 'Harden-Windows.ps1')) -ForegroundColor Yellow
    exit 0
}

# Kick off the hardener automatically (it requires admin, so launch it elevated).
$hardener = Join-Path $OutDir 'Harden-Windows.ps1'
if (Test-Path $hardener) {
    if ($RunOnce) {
        Write-Host "Launching Harden-Windows.ps1 -RunOnce $($modeArgs -join ' ') (applies once, then self-deletes scripts)..." -ForegroundColor Cyan
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File',"`"$hardener`"",'-RunOnce') + $modeArgs
        } catch { Write-Warning "  could not launch Harden-Windows.ps1: $($_.Exception.Message)" }
    } else {
        Write-Host "Launching Harden-Windows.ps1 $($modeArgs -join ' ') (elevated)..." -ForegroundColor Cyan
        try {
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoExit','-ExecutionPolicy','Bypass','-File',"`"$hardener`"") + $modeArgs
        } catch { Write-Warning "  could not launch Harden-Windows.ps1: $($_.Exception.Message)" }
    }
} else {
    Write-Host ("  Harden-Windows.ps1 not found at: {0}" -f $hardener) -ForegroundColor Yellow
    Write-Host ("  run it manually from an ELEVATED prompt: powershell -ExecutionPolicy Bypass -File `"{0}`"" -f $hardener) -ForegroundColor Yellow
}

Write-Host '  ...and undo with:'
Write-Host ("  powershell -ExecutionPolicy Bypass -File `"{0}`"" -f (Join-Path $OutDir 'Undo-Hardening.ps1')) -ForegroundColor Yellow
Write-Host ''
Write-Host 'Tip: if you do NOT want the GitHub CLI left installed, run:  winget uninstall GitHub.cli' -ForegroundColor DarkGray
