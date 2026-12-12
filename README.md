# Bascline Bootstrap

**Bascline** makes a hardened, debloated Windows machine a single command away. One line
pulls the full toolset, signs you in securely, and runs a defense-in-depth cleanup that
kills telemetry, trims the cruft, and locks down defaults - while keeping the Microsoft
Store, OneDrive, Office, printing, VPN, Windows Update, and Windows Defender working.
Choose your tier (`Client`, `Enterprise`, `Paranoid`), run it, and undo everything
anytime.

One command to set up **Bascline** - the Windows 10/11 hardening and debloat tool that
cleans, locks down, and streamlines your PC in a single pass.

## What this is

This is the **bootstrap** entry point. It does one thing: pull the Bascline scripts from a
private repository onto your machine. It is the only public piece of the product, so you
can grab it without an account - and it never contains, reveals, or stores any private
scripts, policies, or configuration.

## How to install

Run this from an **elevated** PowerShell (Run as Administrator):

```powershell
iex (irm https://raw.githubusercontent.com/Kinsman4249/bascline-bootstrap/main/bootstrap.ps1)
```

The first time you run it, Bascline signs you in with GitHub device flow (a one-time code
you approve in your browser - passkeys/2FA work). It then downloads the full Bascline
script set into your current folder and **automatically launches the next script** - the
hardener for a run-once/normal pass, or the undo for a revert - elevated, with your chosen
mode. You don't need to run anything by hand; just follow the prompts and accept the UAC
elevation when it appears.

## Interactive menu

After sign-in, the bootstrap asks what you want to do:

- **1. Run once** - harden the machine and apply per-user settings once, then self-delete the
  Bascline scripts (the settings backup is kept so you can still undo later).
- **2. Revert** - undo all previous hardening, then self-delete the scripts.

For a hardening pass it then asks which **mode** to run:

- **1. Consumer** - keeps Microsoft account sign-ins working and asks which consumer apps and
  features to remove (Copilot, Xbox, Solitaire, Phone Link, Maps, Bing).
- **2. SMB** - client-safe default hardening (the Bascline default).
- **3. Enterprise** - adds enterprise-grade hardening without disturbing daily use.
- **4. Paranoid** - maximum cleanup that still boots as a daily driver.

You can skip the menus by passing flags: `-RunOnce` / `-Undo` for the action, and
`-Consumer` / `-Enterprise` / `-Paranoid` for the mode.

## What Bascline does

Bascline sets a hardened baseline for your Windows PC and cascades the cleanup:

- **Removes telemetry** and disables tracking services
- **Debloats** unwanted apps and Windows cruft
- **Hardens defaults** across network, services, and defense-in-depth
- **Keeps what you rely on working**: the Microsoft Store, OneDrive, Office, printing, VPN,
  Windows Update, and Windows Defender
- **Deploys uBlock Origin by default** - a normal, user-removable ad/tracker blocker, so you get
  protection without being locked in

Three tiers let you choose how far to go - client-safe by default, plus `-Enterprise` and
`-Paranoid` modes - and everything you change is fully reversible.

## Baselines it follows

Bascline is built to map onto widely accepted security baselines and guidance, so the
hardening you get aligns with recognized standards without breaking normal use:

- **CIS Benchmarks** for Windows
- **ACSC** (Australian Cyber Security Centre) hardening guidance
- **NSA** cybersecurity guidance
- **DISA STIG** (Security Technical Implementation Guide) settings for Windows 10/11
- **NIST SP 800-171** recommendations
- **CISA** best practices and top ransomware controls
- **Microsoft 365 Apps / Edge / Intune (MDM)** security baseline equivalents
- **CCCS** (Canadian Centre for Cyber Security) guidance

Bascline applies the high-value settings from these frameworks and skips the ones that
would break a normal day-to-day machine.

## Contact

**Bascline is a commercial product.** For purchase, licensing, or a quote, contact:

- **Email:** [info@ethanantonio.com](mailto:info@ethanantonio.com)
- **Web:** [ethanantonio.com](https://ethanantonio.com) - use the contact page

## License

Copyright (c) 2026 Ethan Antonio. All rights reserved.

This **bootstrap script** is provided as-is under the terms in the [`LICENSE`](LICENSE)
file. You may run it to set up Bascline on your own machine. It is not licensed for
redistribution, resale, or commercial bundling without prior written permission.

**A valid license for the Bascline software is required to use this bootstrapper.** The
bootstrap only fetches and installs Bascline; it does not grant a license to Bascline
itself.

The **Bascline product** this bootstrap fetches (the hardening and debloat toolset) is
licensed separately and sold under the terms agreed at purchase. Contact me for licensing,
volume, or enterprise pricing.
