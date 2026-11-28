# Lotts Labs

**A clear, local-first view of network activity on Windows.**

[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows)](https://github.com/myk02/LottsLab/releases/latest)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-DEA584?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)

Lotts Labs helps you see which apps are using your network, what ports are open, and the state of key Windows protections. It runs as a desktop dashboard or a compact widget.

<p align="center">
  <img src="docs/lotts-labs-overview.svg" alt="Lotts Labs desktop dashboard overview with sample data" width="850" />
</p>

## What it does

- Shows active network connections, remote IP addresses, open ports, and related processes.
- Summarizes sampled network traffic and selected Windows Defender, Firewall, VPN, and DNS status.
- Highlights local behavior clues so you can review unusual activity.
- Lets you choose certain Windows Firewall actions. Administrator rights may be needed.
- Keeps a live summary close by in compact mode.

```mermaid
flowchart LR
    A[Windows connections and processes] --> B[Local checks]
    B --> C[Lotts Labs dashboard]
    C --> D[Review a finding]
    D -->|You choose| E[Optional Firewall action]
```

## Install

1. [Download the Windows installer](https://github.com/myk02/LottsLab/releases/latest).
2. Open `LottsLabsSetup-*-x64.exe` and follow the steps.
3. Start **Lotts Labs** from the Start menu.

The installer is for 64-bit Windows 10 and Windows 11. You do not need Rust or a separate runtime. The installer is currently unsigned, so Windows may show an unknown-publisher notice.

## What to know

Lotts Labs is a network visibility and response helper, not antivirus software. A behavior flag is a clue to review, not proof of malware. Network and process samples stay on your PC; optional AI explanations send a reduced snapshot to the AI service you configure. The app does not inspect packet contents or TLS traffic.

Read the [security design](SECURITY_DESIGN.md) for details and limits.

## Build from source

On Windows, install Rust with the MSVC target and Visual Studio Build Tools with **Desktop development with C++**, then run:

```powershell
cargo build --release
```

To build the installer, install Inno Setup 6 and run `.\package-windows.ps1` in PowerShell.

## Project status

Lotts Labs is under active development. Firewall actions follow Windows policy and may need administrator rights. There is no project license yet.

