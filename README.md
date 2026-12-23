# MLVScan

<p align="center">
  <img src="icon.png" alt="MLVScan Icon" width="128" />
</p>

**MLVScan** is a security-focused mod loader plugin that protects your game by scanning mods for malicious patterns *before* they execute.

Supports **MelonLoader**, **BepInEx 5.x**, and **BepInEx 6.x** (Mono & Il2Cpp).

![MLVScan Example](demo.png)

## ⚡ Quick Start

### For MelonLoader
1. **Download** the latest `MLVScan.MelonLoader.dll` from [Releases](../../releases).
2. **Install** by dropping it into your game's `Plugins` folder.
3. **Play!** MLVScan automatically scans mods on startup.

### For BepInEx 5.x
1. **Download** the latest `MLVScan.BepInEx5.dll` from [Releases](../../releases).
2. **Install** by dropping it into your game's `BepInEx/patchers` folder.
3. **Play!** MLVScan automatically scans plugins before they load.

### For BepInEx 6.x Mono
1. **Download** the latest `MLVScan.BepInEx6.Mono.dll` from [Releases](../../releases).
2. **Install** by dropping it into your game's `BepInEx/plugins` folder.
3. **Play!** MLVScan automatically scans plugins before they load.

### For BepInEx 6.x Il2Cpp
1. **Download** the latest `MLVScan.BepInEx6.IL2CPP.dll` from [Releases](../../releases).
2. **Install** by dropping it into your game's `BepInEx/plugins` folder.
3. **Play!** MLVScan automatically scans plugins before they load.

## Blocking Policy

MLVScan now separates **threat verdicts** from **scan completeness**:

- `BlockKnownThreats = true` blocks exact malicious sample matches and known malware-family matches.
- `BlockSuspicious = true` blocks suspicious verdicts when Core recommends blocking. Explicit advisory verdicts remain visible for review without disabling the mod; existing suspicious verdicts still recommend blocking by default.
- `BlockIncompleteScans = false` leaves incomplete scans as **manual review required** by default instead of blocking them automatically.
- `WhitelistedHashes` is now strictly user-managed. `2.0.0` no longer seeds any default safe hashes into loader configs.

An advisory verdict does not override `BlockIncompleteScans`: an incomplete scan can still be blocked under that independent policy. Advisory results require the same trusted-cache conditions as clean results. The cache format has changed, so older cache entries are rescanned.

Since `2.2.0`, local scans have no file-size cutoff. Internal analysis limits still apply, and files that reach one are reported as manual review required unless you explicitly enable `BlockIncompleteScans`. Files that are not managed .NET code, such as native DLLs, are logged as not applicable. That is not a clean verdict, but exact known-malicious sample checks still apply.

## Optional Report Upload

MLVScan can optionally send scan reports to the MLVScan API to help fix false positives. This is **off by default** and requires your explicit consent.

- **MelonLoader:** Set `EnableReportUpload = true` in `MelonPreferences.cfg` under `[MLVScan]`
- **BepInEx:** Set `EnableReportUpload = true` in `BepInEx/config/MLVScan.cfg`

The first time a suspicious or known-malicious mod is detected, MLVScan shows a one-time message. Local reports are always generated regardless of upload settings.

## 📚 Documentation

Detailed documentation is available at **[mlvscan.com/docs](https://mlvscan.com/docs/libraries/mlvscan)**:

*   **[Getting Started](https://mlvscan.com/docs/libraries/mlvscan/getting-started)** - Installation and settings for MelonLoader and BepInEx.
*   **[Whitelisting](https://mlvscan.com/docs/libraries/mlvscan/whitelisting)** - How to use the SHA256 whitelist.
*   **[Reports and Triage](https://mlvscan.com/docs/libraries/mlvscan/reports-and-triage)** - How to read results and handle false positives.
*   **[Architecture](https://mlvscan.com/docs/libraries/mlvscan/architecture)** - How the ecosystem works.
*   **[FAQ](https://mlvscan.com/docs/libraries/mlvscan/faq-and-troubleshooting)** - Common questions and troubleshooting.

### Key Differences

**MelonLoader:**
- Runs as a plugin during the mod loading phase
- Configuration stored in `MelonPreferences.cfg`
- Reports saved to `UserData/MLVScan/Reports/`

**BepInEx 5.x:**
- Runs as a preloader patcher (scans before chainloader)
- Configuration stored in `BepInEx/config/MLVScan.cfg`
- Reports saved to `BepInEx/MLVScan/Reports/`
- Install via `BepInEx/patchers` folder

**BepInEx 6.x (Mono / Il2Cpp):**
- Runs as a plugin (scans during plugin initialization)
- Configuration stored in `BepInEx/config/MLVScan.cfg` (same as 5.x)
- Reports saved to `BepInEx/MLVScan/Reports/` (same as 5.x)
- Uses `[BepInPlugin]` attribute-based packaging
- Supports both Mono and Il2Cpp runtimes

## 🛡️ Powered by MLVScan.Core

MLVScan is built on **[MLVScan.Core](https://github.com/ifBars/MLVScan.Core)**, a cross-platform malware detection engine.
The same protection is also available for web browsers via **[MLVScan.Web](https://github.com/ifBars/MLVScan.Web)**.

## 🤝 Contributing

We welcome contributions! Please see the [Contributing Guidelines](https://github.com/ifBars/MLVScan.Core/wiki/Contributing) in the Core repository for adding new detection rules.

---
*Licensed under GPL-3.0*
