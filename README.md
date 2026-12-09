<p align="center">
  <img src="assets/winsentinel-banner.jpg" alt="WinSentinel - Windows Privacy, Telemetry Audit & System Hardening" width="100%">
</p>

# WinSentinel 🛡️
### Enterprise-Grade Windows Privacy, Telemetry & Bloatware Hardening Suite

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-blue.svg)](https://microsoft.com/powershell)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011%20%7C%20Server-lightgrey.svg)](https://microsoft.com/windows)
[![License: Free Non-Commercial](https://img.shields.io/badge/License-Free%20Non--Commercial-red.svg)](LICENSE)
[![Status: Production](https://img.shields.io/badge/Status-Production%20Ready-brightgreen.svg)]()

**WinSentinel** is an automated audit, telemetry de-bloat, and hardware hardening suite for **Windows 11, 10, and Windows Server (2019/2022/2025)**. It eliminates invasive OS diagnostics, background microphone/voice interception hooks, silent Store pushes, and manufacturer companion apps without breaking Windows Updates or core drivers.

> **Non-Commercial Use Only:** Provided free of charge strictly for personal, educational, academic research, and internal non-commercial defensive operations under the [CROW INNOVATIONS Non-Commercial Software License](LICENSE). Commercial use, paid consulting, MSSP deployment, or commercial redistribution is prohibited without prior written approval.

---

## 🚨 Windows Tracking Software & Bloatware List

> 📖 **Architecture Guide:** For binary file paths, service configs, registry keys, and network flows, see the **[Windows 11 Telemetry & Architecture Guide](WINDOWS-11-TELEMETRY-AUDIT.md)**.

| Component / Service | Threat Category | What It Tracks & Records | Destination / Recipient | Deep Dive |
| :--- | :--- | :--- | :--- | :--- |
| **`DiagTrack`** | OS Telemetry | System crashes, app usage, hardware IDs, OS events | Microsoft (`v10.events.data.microsoft.com`) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-connected-user-experiences-and-telemetry-diagtrack) |
| **`CompatTelRunner.exe`** | Disk Scanner | Full storage drive scan (`Appraiser`, `Exp`, `MareBackup`); executable hashes & driver inventory | Microsoft (Appraiser Backend) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-microsoft-compatibility-appraiser-compattelrunnerexe) |
| **`DPS` / `PcaSvc`** | Crash & Hang Logging | Monitored binary execution events, crash frequency, app hangs (`PcaPatchDbTask`) | Microsoft (Diagnostics Engine) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#2-diagnostic-policy-service-dps) |
| **`wsqmcons.exe` / `dmclient.exe`** | Hardware & SIUF Telemetry | USB peripheral IDs, connection timestamps, background feedback/diagnostic uploads | Microsoft (CEIP / SIUF Servers) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#2-customer-experience-improvement-program-ceip--wsqmconsexe--siuf-feedback-dmclientexe) |
| **`DMRClient.exe`** | Companion Retrieval | Hardware IDs of connected monitors/peripherals to auto-push apps | Microsoft (`dmd.metaservices.microsoft.com`) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-device-metadata-retrieval-client-dmrclientexe) |
| **`LGMonitorApp`** | OEM Companion App | Monitor telemetry, firmware status, display metrics | LG Electronics Servers | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#vector-3-device-metadata-retrieval--silent-companion-bloatware) |
| **`ContentDeliveryManager`** | Ad & App Push Engine | Ad impressions, user click engagement, Start menu clicks | Microsoft (Cloud Content Relay) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#4-content-delivery-manager--scoobe-prompts) |
| **`AdvertisingInfo`** | User Profiling | Cross-application advertising identifier (GUID) | Microsoft Advertising Network | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-windows-advertising-id) |
| **Bing Taskbar Search** | Search Tracking | Keystrokes and search queries typed into the Windows taskbar | Microsoft Bing (`bing.com`) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-start-menu-web-search--bing-queries) |
| **`HarvestContacts`** | Contact Harvesting | Address books, emails, typing vocabulary, handwriting ink | Microsoft Personalization Engine | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#2-predictive-text--contact-harvesting-harvestcontacts) |
| **`GameDVR` / `AppCapture`** | Display / Screen Hook | Injects hooks into DirectX/Vulkan frames; records gameplay buffers | Local Disk Buffer / Xbox Live | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#vector-5-graphics-hooks--screen-recording) |
| **`SoundTune.exe`** | Voice / Audio Filter | Real-time microphone audio stream via Audio Processing Object (APO) | Micro-Star International (MSI) / Local AI | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-msi-sound-tune) |
| **`IgoAudioService`** | Voice Interception | Kernel/driver-level microphone stream for AI voice extraction | intelliGo / Realtek Driver Pipeline | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#2-intelligo-audio-service-igoaudioservice) |
| **`NahimicService`** | Audio Processing Object | Core Audio playback and microphone capture endpoint streams | A-Volute / SteelSeries Servers | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-nahimic-audio-engine-nahimicservice) |
| **`MSI Center` / Services** | OEM System Telemetry | Hardware temperatures, voltages, running game titles, UUID | Micro-Star International (MSI) | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-threat-vector-quick-reference-matrix) |
| **`SteelSeries GG` (Moments)** | Screen / Audio Capture | Continuous screen recording buffer and audio capture | SteelSeries Analytics Servers | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-threat-vector-quick-reference-matrix) |
| **`CrossDeviceResume.exe`** | Cross-Device Sync | Syncs clipboard text, OneDrive resume state, SMS/call notifications (`CDP`) | Microsoft Cloud Relay | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#1-phone-link--cross-device-resume-host) |
| **`WindowsAI` / Snapshots** | AI Data Analysis | Local AI data analysis and snapshot capture policies | Local AI / Microsoft Cloud | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-threat-vector-quick-reference-matrix) |
| **Edge Startup Boost** | Browser Preloader | Browser session tokens, background extensions, navigation logs | Microsoft Edge Analytics | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#2-microsoft-edge-startup-boost--autolaunch) |
| **Ad-Supported Appx Bloat** | Sponsored Apps | Usage metrics and ad impressions (Solitaire, BingTranslator, etc.) | Microsoft & Partner Ad Networks | [Read](WINDOWS-11-TELEMETRY-AUDIT.md#3-threat-vector-quick-reference-matrix) |

---

## ⚡ Quick Start: 1-Click Interactive Menu

1. Right-click **`Run-WinSentinel.bat`** and select **"Run as administrator"**.
2. Select your desired operation from the console menu:
   * **`[1]` Non-Destructive System Audit:** Scans your system and calculates a Hardening Compliance Score (0%–100%) without changing settings.
   * **`[2]` Full System Hardening & Bloatware Purge:** Executes complete lockdown across all 15 vectors with safety backup.
   * **`[3]` Anti-Bloat & Policy Lockdown:** Blocks silent Store installs, Advertising ID, Cloud Consumer features, Cross-Device Resume, Windows AI analysis, and device companion apps.
   * **`[4]` Purge Bloatware Apps Only:** Uninstalls and deprovisions consumer bloatware packages from current and future profiles.
   * **`[5]` Neutralize Audio & Voice Hooks Only:** Stops and disables Nahimic, intelliGo, and MSI Sound Tune microphone monitors.
   * **`[6]` Tracking & Metadata Firewall Blocks:** Blocks outbound traffic for `DMRClient.exe`, `CompatTelRunner.exe`, `wsqmcons.exe`, `dmclient.exe`, and `CrossDeviceResume.exe`.
   * **`[7]` Create Safety Backup:** Creates a Windows Restore Point and exports registry keys to `C:\WinSentinel_Backups\`.

---

## 💻 PowerShell CLI & Remote Automation

Run WinSentinel programmatically across individual endpoints, Active Directory Group Policies, or MDM tools (**Microsoft Intune, SCCM, Ansible**):

```powershell
# Run a non-destructive audit and export report to JSON
.\WinSentinel.ps1 -AuditOnly -ExportReport "C:\Reports\AuditReport.json"

# Apply anti-bloatware lockdown with automated safety backup
.\WinSentinel.ps1 -BlockBloatware -Backup

# Purge installed and staged bloatware packages (AppX & Provisioned Images)
.\WinSentinel.ps1 -PurgeBloatware

# Neutralize proprietary audio & microphone interception hooks
.\WinSentinel.ps1 -NeutralizeAudio

# Full system hardening (silent, headless deployment with custom log file)
.\WinSentinel.ps1 -RemediateAll -Backup -Silent -LogPath "C:\ProgramData\WinSentinel\deploy.log"
```

---

## 🔒 Enterprise Stability & Safety Guarantees

* **Windows Updates:** Cumulative OS patches, Windows Defender definitions, and quality updates remain **100% operational**.
* **Zero Driver Breakage:** Audio playback, microphone inputs, GPUs, network adapters, and monitors continue functioning via standard Windows Core drivers.
* **Plug-and-Play Hardware:** New mice, keyboards, monitors, and USB peripherals install immediately without requiring OEM bloatware.
* **Non-Destructive Rollback:** Creates a System Restore Point (client OS) and exports registry branches to `C:\WinSentinel_Backups\` before any modification.

---

## 📄 License & Non-Commercial Terms

Licensed under the **[CROW INNOVATIONS Non-Commercial Software License](LICENSE)**:
* **Permitted (Free Non-Commercial Applications):** Personal endpoint defense, educational use, academic/security research, and internal non-commercial defensive or forensic operations.
* **Prohibited Without Written Approval:** Commercial products/services, paid consulting engagements, Managed Security Service Provider (MSSP) offerings, fee-based training, resale, or commercial redistribution.

For commercial licensing inquiries, visit [CROW Innovations](https://crowinnovations.com). Maintained by [CROW Innovations](https://github.com/CROWInnovations).
