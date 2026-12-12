# Bascline Bootstrap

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
script set into your current folder. From there, run the hardener:

```powershell
powershell -ExecutionPolicy Bypass -File .\Harden-Windows.ps1
```

## What Bascline does

Bascline sets a hardened baseline for your Windows PC and cascades the cleanup:

- **Removes telemetry** and disables tracking services
- **Debloats** unwanted apps and Windows cruft
- **Hardens defaults** across network, services, and defense-in-depth
- **Keeps what you rely on working**: the Microsoft Store, OneDrive, Office, printing, VPN,
  Windows Update, and Windows Defender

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

This bootstrap script is provided as-is. The Bascline product it fetches is licensed
separately and sold under the terms agreed at purchase.
