# Lotts Labs for Windows

The Windows installer targets x64 PCs running Windows 10 (version 1607 or later) or Windows 11. It installs per-user, adds Start Menu and optional desktop shortcuts, and starts the compact monitor at sign-in. The installed app runs directly; it does not need Rust or the source project.

## Build a release installer

Install Rust with the MSVC target, Visual Studio Build Tools with **Desktop development with C++**, and Inno Setup 6. Then run this from PowerShell in the project folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\package-windows.ps1
```

The script builds `LottsLabsSetup-<version>-x64.exe` under `dist\` and embeds the LottsLab GitHub Releases page in the app's **Download / update Lotts Labs** button. Upload the built installer to that page after release approval. The button opens the release page; Windows presents the installer and the user chooses when to install an update. To publish on a different HTTPS page, pass it with `-DownloadUrl`.

The packaging build statically links the MSVC runtime so users do not need Rust or a separate Visual C++ runtime installation. The installer currently targets x64 Windows. For public distribution, sign the installer and application with the publisher's Windows code-signing certificate so Windows can verify the publisher and reduce SmartScreen warnings.

The installer is per-user and does not request administrator access at install time. Windows Firewall changes still require the app to be relaunched as administrator.
