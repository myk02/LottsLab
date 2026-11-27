<div align="center">

# Lotts Labs

### A clear, local-first view of network activity on Windows

[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows)](https://github.com/myk02/LottsLab)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-DEA584?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License not specified](https://img.shields.io/badge/license-not%20specified-lightgrey?style=flat-square)](#project-status)

[Download for Windows](https://github.com/myk02/LottsLab/releases/latest) · [Security design](SECURITY_DESIGN.md) · [Roadmap](SECURITY_ROADMAP.md)

<img src="docs/lotts-labs-overview.svg" alt="Lotts Labs overview dashboard illustration" width="100%" />

</div>

Lotts Labs is a native Windows desktop monitor for reviewing active TCP connections, listening TCP and UDP ports, process activity, network traffic, and selected Windows protection settings. It brings that information into a full dashboard and a compact widget that can stay available while the window is minimized.

> **Security scope:** Lotts Labs is a visibility and response helper, not an antivirus engine or a full endpoint detection platform. Its local behavior rules provide triage signals, not proof that an IP address or process is malicious or safe.

## What it shows

- **Connections:** active TCP peers, remote IP addresses, process owners when Windows provides them, and the local reason for any flag.
- **Listeners:** TCP and UDP ports bound on the PC, including whether a listener is exposed beyond loopback.
- **Processes:** process names, paths, resource use, associated sockets, and behavior hints that may merit review.
- **Traffic:** sampled inbound and outbound interface rates and short history graphs.
- **Protection status:** Windows Defender, Windows Firewall, VPN connection state, DNS configuration, and Sentinel-era policy state retained for compatibility with earlier installs.
- **Response controls:** review a finding, then explicitly choose a process, IP, or port action. Windows Firewall changes require administrator rights.
- **Compact widget:** a small live summary of connections, listeners, processes, flagged peers, protection status, network traffic, and recent alerts.

## How the monitoring loop works

<div align="center">
<img src="docs/monitoring-flow.svg" alt="Diagram of Windows data collection, local rule checks, alerts, optional AI explanation, and user-confirmed firewall response" width="100%" />
</div>

The collector samples local OS state once per second. It checks process context and connection patterns, then presents findings for review. Confirmed blocking actions use Windows Firewall and can be removed from the app. Optional AI explanations are separate from detection and require the user to configure and enable them.

## Install

The intended release installer targets **x64 Windows 10 (version 1507 or later) and Windows 11**. It installs per user, creates Start Menu and optional desktop shortcuts, and adds a compact-mode shortcut to the current user's Startup folder.

The installer build script and Inno Setup definition are included. There is not yet a published installer attached to the Releases page; the in-app **Download / update Lotts Labs** button opens that page. See [DISTRIBUTION.md](DISTRIBUTION.md) for packaging instructions.

## Build from source

Building on Windows requires Rust with the MSVC target and Visual Studio Build Tools with **Desktop development with C++**.

```powershell
cargo check --offline
cargo build --release
```

To create the Windows installer, install Inno Setup 6 and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\package-windows.ps1
```

The installer will be written to `dist\LottsLabsSetup-<version>-x64.exe`. The release package statically links the Microsoft C runtime, so users do not need Rust or a separate Visual C++ runtime. For public distribution, sign the installer and executable with the publisher's Windows code-signing certificate.

## Privacy and coverage

- Socket and process samples are collected locally. The app does not capture packet payloads or inspect TLS contents.
- UDP inventory is limited to local listeners; the sampler does not enumerate remote UDP peers and may miss short-lived sockets between samples.
- Some protected Windows sockets may not expose their owning process. Lotts Labs reports incomplete coverage rather than guessing.
- There is no built-in live IP reputation service. A flagged address is shown with the observed process and rule evidence; the flag is not a malware verdict.
- Firewall blocking is scoped to the selected IP, executable, or inbound port. IP blocks can affect multiple apps, and changes require Windows Firewall to be active and administrator permission.
- AI explanations are optional. When enabled, the app sends a reduced snapshot to the configured AI service; review its data handling before opting in.

See [SECURITY_DESIGN.md](SECURITY_DESIGN.md) for detailed behavior and limits.

## Project layout

```text
src/
  main.rs       Desktop application, pages, and user actions
  monitor.rs    Windows socket sampling and local behavior checks
  security.rs   Windows Firewall, Defender, VPN, DNS, and startup helpers
  domain.rs     Shared connection, process, alert, and snapshot types
  ai.rs         Optional, user-configured AI explanations
  brand.rs      Scalable Lotts Labs mark and app icon
assets/         App icon and logo artwork
docs/           README diagrams
```

## Project status

Lotts Labs is under active development. Windows Firewall features depend on local Windows policy and may require elevation. The installer is unsigned until a publisher code-signing certificate is configured. No license has been selected yet.
