<div align="center">

<img src="docs/assets/icon.svg" alt="AI-Net-Guard" width="80" height="80" />

# AI-Net-Guard

**Zero-resident Windows 11 / 10 kernel WFP static firewall, DNS / IPv6 / WebRTC leak shield, and native standalone WPF configurator.**

Built for AI coding agents (`Claude Code` · `Cursor` · `Codex` · `Gemini CLI`) and TUN proxies (`v2rayN` · `Xray` · `sing-box` · `Mihomo`) — no resident background process, static kernel WFP rules continuously enforced, and direct domestic & LAN traffic.

[![Release](https://flat.badgen.net/github/release/YOIMIYA66/AI-Net-Guard?label=Release&color=3b82f6)](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest)
[![CI Build](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml)
[![License: MIT](docs/assets/badges/license.svg)](LICENSE)
[![Windows](docs/assets/badges/windows.svg)](#quick-start)
[![Zero Daemon](docs/assets/badges/zero-daemon.svg)](#zero-resident-event-engine--multi-core-support)

[简体中文](README.md) · **English**

[Why AI-Net-Guard](#why-ai-net-guard) · [Kernel Data Path](#kernel-static-fail-closed-data-path) · [Quick Start](#quick-start) · [17 Policies](#17-configurable-policies) · [Release Assets & Support](#release-assets--supported-environments) · [Maintenance](#daily-usage--maintenance) · [Scripts & Layout](#scripts--repository-layout) · [Boundaries](#known-security-boundaries)

</div>

---

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Static Kernel WFP Rules Continuously Enforced</strong><br />
      Whenever TUN drops or switches nodes, Windows <code>WFP ALE</code> blocks non-whitelisted physical egress without waiting for a user-mode daemon, while 6,516 collapsed CN IPv4 prefixes and LAN pass through Windows WFP stateful flow caching.
    </td>
    <td width="50%" valign="top">
      <strong>DNS · IPv6 · WebRTC Multi-Layer Shield</strong><br />
      Disables <code>SMHNR</code> parallel DNS racing, <code>LLMNR/mDNS/NetBIOS</code>, and physical IPv6, backed by per-process browser UDP blocks, Chromium policies, and a routing-layer 12-port STUN/TURN guard (scope limits listed below).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>No Resident Background Process (Event-Driven)</strong><br />
      Zero idle background processes; <code>NetworkProfile</code>, boot, and S3/S0ix resume events start a scheduled check and repair, and the process exits when finished.
    </td>
    <td width="50%" valign="top">
      <strong>Standalone WPF GUI + Three-Tier Offline Rescue</strong><br />
      Auto-detects <code>v2rayN</code> and active cores (Xray / sing-box / Mihomo), orchestrates 17 declarative policies (16 protection/self-heal + 1 AutoSystemProxy preference) with EN/ZH toggle, and ships three-mode <code>Emergency-Rescue.bat</code>.
    </td>
  </tr>
</table>

---

## Why AI-Net-Guard?

Pairing Windows TUN proxies with AI coding tools routinely exposes three silent failure modes: physical `0.0.0.0/0` default routes fall back directly when the proxy restarts; Windows `SMHNR` broadcasts plaintext DNS across physical and virtual adapters concurrently; and built-in or third-party unconstrained `Allow` firewall rules bypass `DefaultOutboundAction=Block`.

| Dimension | Traditional TUN Setup | AI-Net-Guard Shield | Underlying Mechanism |
| :--- | :--- | :--- | :--- |
| **Proxy Crash / TUN Drop** | Falls back to raw ISP IP; foreign API calls leak | **Static kernel rules stay active**; domestic & LAN stay up | Windows Kernel WFP ALE drops non-whitelisted physical outbound flows without waiting for a user-mode process |
| **DNS Leak & Racing** | Physical NIC and TUN race plaintext DNS queries | **Locked static DNS (`223.5.5.5`) + SMHNR & browser DoH off** | Parallel DNS, LLMNR/mDNS, and NetBIOS disabled; encrypted DoH in TUN |
| **IPv6 & WebRTC Bypass** | ISP IPv6 / WebRTC STUN bypasses TUN directly | **Physical IPv6 detached + dual-layer STUN/TURN block** | Unbinds physical `ms_tcpip6`, blocks 12 STUN/TURN ports + Chromium policy |
| **Background Overhead** | Resident guard daemons use 50–150 MB RAM | **No resident background process (0 idle processes / 0 MB idle RAM)** | Native Windows Event Log Task Scheduler hooks; runs and exits |
| **Dual-Core Relay Lag** | TUN frontend + backend create internal loopback hops | **End-to-end direct physical egress**; zero double-hop | Injects `/32` LPM host routes directly onto the physical adapter |
| **Rogue Rule Drift** | Installers add `interfacetype=any` Allow rules silently | **Structural whitelist audit**; rogue rules quarantined | Single-pass registry audit isolates unconstrained Allow rules |

---

## Kernel Static Fail-Closed Data Path

Whether TUN is online or crashes unexpectedly, static kernel filtering remains continuously enforced with no background daemon:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/datapath-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/datapath-light.svg" />
    <img src="docs/assets/datapath-light.svg" alt="AI-Net-Guard Fail-Closed WFP and DNS Data Path" width="100%" />
  </picture>
</p>

<sub>Automatically adapts to your GitHub light or dark theme.</sub>

### Zero-Resident Event Engine & Multi-Core Support

| Subsystem | Behavior & Coverage |
| :--- | :--- |
| **Event-Driven Self-Heal**<br />`AI-Guard-Mode-Event` | Subscribes to `NetworkProfile 10000/10001`, `Power-Troubleshooter 1` / `Kernel-Power 107/507` (S3/S0ix resume), `BootTrigger`, and a 60-minute fallback. The task checks DNS, node rules, unconstrained Allow rules, active TUN state, and stale proxies as needed in Session 0, then exits. |
| **Xray Native TUN** | Binds `AI-Guard-Allow-TUN-Alt` (`xray_tun`) and `AI-Guard-Allow-Node-*`; includes the Win11 24H2 Wintun `Error 5: Access is denied` IPv6 fix ([`patches/xray-win11-24h2-tun.patch`](patches/xray-win11-24h2-tun.patch)). |
| **sing-box Native TUN** | Binds `AI-Guard-Allow-TUN` (`singbox_tun`) and static node rules with native L3 capture, port 53 hijack, and Hysteria2 port-hopping ranges. |
| **v2rayN Dual-Core (Rec.)** | `singbox_tun` frontend + `xray.exe` backend; `/32` LPM host routes send Xray sockets directly out the physical NIC to eliminate double-hop loopback overhead. |
| **Mihomo / Clash TUN** | Dynamically detects `mihomo_tun` / `Meta` adapter aliases and binds companion allow rules. |

Historical measurement reference: in one v5.9.10 Windows 11 run, the steady-state check took 2.398 seconds and the duplicate-event debounce path took 1.277 seconds (single run; timing varies by host and repairs required — see [v5.9.10 validation results](docs/releases/v5.9.10.md#验证结果)).

---

## Quick Start

### One-Click AI Assisted Setup (Safety-First)

Because AI-Net-Guard modifies Windows Firewall (WFP), DNS, and IPv6 settings, paste this safety-guarded prompt into **Claude Code / Codex CLI / Antigravity / Cursor / Qoder CLI** to audit first and confirm before any system change:

```text
Please safely evaluate and assist me in setting up YOIMIYA66/AI-Net-Guard on Windows:

1. Start read-only (modify zero system settings): inspect my Windows version and check whether `v2rayN` / `Xray` / `sing-box` / `Mihomo` is installed with TUN active. Explain the 17 configurable policies (16 enabled by default: 15 protection/self-heal switches + AutoSystemProxy), the 45-minute auto-rollback safety timer (consistent across GUI and CLI with expiry readback), and the three-mode offline `Emergency-Rescue.bat`.
2. Prefer guiding me to download `AI-Net-Guard.exe` (or the full `AI-Net-Guard-portable.zip` bundle) and `Emergency-Rescue.bat` from GitHub Releases for GUI deployment. If I explicitly choose CLI setup, clone `https://github.com/YOIMIYA66/AI-Net-Guard.git` and run read-only audits first (`.\scripts\00-audit.ps1` and `.\scripts\04-wfp-audit.ps1`), then summarize findings.
3. Strict guardrails: do NOT mutate Windows Firewall WFP rules, DNS, IPv6 bindings, or directory ACLs without my explicit step-by-step approval and confirming `Emergency-Rescue.bat` is staged.
4. After approved deployment, verify health with the non-elevated read-only check `.\scripts\07-mode.ps1 -Status`.
```

### Option A: Native WPF GUI Configurator (Recommended)

Zero extra runtime installation, single-file executable:

1. Download `AI-Net-Guard.exe` (or the complete `AI-Net-Guard-portable.zip` bundle) and `Emergency-Rescue.bat` from [GitHub Releases](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest).
2. Double-click `AI-Net-Guard.exe` (prompts once for UAC elevation). It auto-detects `v2rayN`, active proxy cores, TUN adapters, and baseline integrity status.
3. Keep the **Recommended Daily Shield** preset (16 switches ON by default: 15 protection/self-heal switches + `AutoSystemProxy`; strict global NRPT DoH OFF), click **Deploy / Apply Settings**, and wait for baseline capture, 45-minute rollback timer arming, deployment to `C:\AI-Net-Guard`, ACL lockdown, and verified event task registration to finish.
4. Built-in utilities include **instant EN/ZH switching**, **current-user system proxy toggle with readback & partial-failure reporting**, **Sync Nodes / Sync Candidates**, **Quick Check (exit codes 0–3)**, **Full Regression**, **Quick Connectivity Rescue (preserving inbound policy & backups)**, and **Full Uninstall (GUID-matched adapter restoration + pending external item notice)**.

> [!TIP]
> **Three-Tier Offline Rescue Tool**: [`Emergency-Rescue.bat`](Emergency-Rescue.bat) is extracted alongside the app at `C:\AI-Net-Guard\Emergency-Rescue.bat` and can also run standalone offline using Windows built-in tools (PowerShell, `netsh`, `schtasks`, `reg`). It offers three explicit modes:
> 1. **Quick Connectivity Rescue (default)**: undoes only AI-Net-Guard outbound blocks, AI-Guard rules/NRPT, and scoped proxy changes, restores DNS/IPv6 from baseline, **preserves existing firewall DefaultInboundAction and all backup/recovery metadata**, and skips Winsock reset;
> 2. **Full Uninstall**: delegates to `09-rollback.ps1` for baseline restoration;
> 3. **System Network Reset**: explicitly lists system-wide changes and requires typing `RESET` before resetting DHCP/IPv6/Winsock (still preserving `DefaultInboundAction`).
>
> Every step checks actual results and reports **Local Recovery**, **Local DNS**, and **External Connectivity** separately (exit codes: `0` recovered / `10` local recovered, external connectivity unconfirmed / `2` partial recovery / `1` failed).

<details>
<summary><strong>Option B: CLI Automation (with 45-Minute Auto-Rollback Safety Net)</strong></summary>

Open an elevated PowerShell (`Win + X -> Terminal (Admin)`):

```powershell
# 1. Stage workspace
Copy-Item -Path .\AI-Net-Guard -Destination C:\AI-Net-Guard -Recurse -Force
cd C:\AI-Net-Guard

# 2. Launch v2rayN with TUN enabled and run read-only audits
.\scripts\00-audit.ps1
.\scripts\04-wfp-audit.ps1

# 3. Harden DNS / IPv6 / SMHNR (creates BatchId + SHA-256 backup\baseline.json)
.\scripts\01-dns-hardening.ps1

# 4. Install static firewall rules with 45-minute auto-rollback safety net (verified on readback)
.\scripts\02-killswitch.ps1 -RollbackMinutes 45

# 5. Verify datapath and commit (installs & verifies event tasks BEFORE cancelling rollback timer;
#    for chained proxies pass -ExpectedEgressIps to verify landing exit IP)
.\scripts\03-verify.ps1 -WfpCheck
.\scripts\08-commit.ps1

# 6. Lock down C:\AI-Net-Guard ACLs
.\scripts\13-harden-acl.ps1
```

</details>

---

## 17 Configurable Policies

All 17 switches are defined in the single source of truth [`scripts/policy-schema.json`](scripts/policy-schema.json) (**16 protection/self-heal policies + 1 `AutoSystemProxy` proxy preference**; **16 enabled by default**, `StrictNrptDoh` OFF by default). They can be toggled in the GUI or applied idempotently from `backup\guard-policy.json` via [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1).

<details>
<summary><strong>Expand all 17 policy keys, defaults, and disable behaviors</strong></summary>

| Category | Policy Key | Feature Name | Default | Summary | When Turned OFF |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **1. Traffic & Firewall** | `AllowCnDirect` | Mainland China IPv4 Allowlist | **ON** | 6,516 collapsed CN prefixes route direct; domestic internet stays up when TUN is off | Strict global fail-closed (domestic blocked when TUN drops) |
| **1. Traffic & Firewall** | `AllowLan` | Local Subnet Access (LAN) | **ON** | Keeps NAS, printers, routers, and LAN devices reachable | Disables `AI-Guard-Allow-LAN` |
| **1. Traffic & Firewall** | `AllowNcsi` | Windows NCSI Probe | **ON** | Allows `13.107.4.52:80` so taskbar avoids false "No Internet" icons | Disables `AI-Guard-Allow-NCSI` |
| **1. Traffic & Firewall** | `QuarantineRogueAllow` | Rogue Outbound Allow Quarantine | **ON** | Detects and isolates unconstrained third-party Allow rules (anti-impersonation) | Stops auto-quarantine and restores isolated rules |
| **2. DNS Shield** | `LockPhysicalDns` | Lock Physical Static DNS (`223.5.5.5`) + Disable Browser DoH | **ON** | Prevents ISP DHCP hijacking and disables Chrome/Edge built-in DoH and prefetch | Restores original DHCP or custom DNS by adapter GUID and restores browser policy |
| **2. DNS Shield** | `DisableSmhnr` | Disable Parallel Multi-Homed DNS (`SMHNR`) | **ON** | Stops physical and virtual adapters from racing DNS queries | Restores default Windows parallel DNS racing |
| **2. DNS Shield** | `DisableLlmnrNetbios` | Disable LLMNR / mDNS / NetBIOS | **ON** | Stops LAN multicast/broadcast name queries and spoofing exposure | Restores default LLMNR, mDNS, and NetBIOS settings |
| **2. DNS Shield** | `StrictNrptDoh` | Strict Global NRPT DoH | **OFF** | Forces all DNS to `1.1.1.1` DoH with no UDP fallback (domestic fails when proxy is off) | Removes `AI-Guard*` NRPT rules |
| **2. DNS Shield** | `BlockWebRtcLeak` | WebRTC STUN/TURN Dual-Layer Shield | **ON** | Blocks 12 STUN/TURN ports (`3478/3479/5349/5350/19302-19309`) on physical NICs and enforces Chrome/Edge policy | Disables WebRTC block rules and restores browser policy |
| **3. IPv6 & Dual-Stack** | `DisablePhysicalIpv6` | Unbind Physical NIC IPv6 | **ON** | Prevents apps from bypassing IPv4 TUN via native ISP IPv6 | Restores `ms_tcpip6` binding by adapter GUID |
| **3. IPv6 & Dual-Stack** | `PreferIpv4Prefix` | Prefer IPv4 Precedence | **ON** | Eliminates IPv6 AAAA timeout stalls in Python / Git / CLI | Restores original `DisabledComponents` and prefix weights |
| **4. Self-Heal & Base** | `ZeroResidentMonitor` | Zero-Resident Event Self-Heal | **ON** | No resident daemon; wakes on network/boot/resume to heal DNS & rules and exits | Unregisters tasks; retains static firewall only |
| **4. Self-Heal & Base** | `AutoNodeSync` | Multi-Core Node Auto-Sync | **ON** | Tracks `v2rayN` node changes, port hopping, and core switches automatically | Freezes current node rules |
| **4. Self-Heal & Base (Proxy Preference)** | `AutoSystemProxy` | Auto-Configure Windows System Proxy | **ON** | Configures current-user WinINET to `v2rayN`'s active local port and syncs `SysProxyType=1` (for chained/residential nodes) | Disables current-user system proxy and sets `SysProxyType=0` (pure TUN mode) |
| **4. Self-Heal & Base** | `AutoHealStaleProxy` | Stale Loopback Proxy Cleanup | **ON** | Clears orphaned `127.0.0.1` WinINET proxies after proxy crashes | Skips stale loopback proxy cleanup |
| **4. Self-Heal & Base** | `DomesticNtp` | High-Availability Domestic NTP | **ON** | Uses Ali/Tencent/NTSC time servers to prevent VLESS clock-skew failures | Restores original Windows time server |
| **4. Self-Heal & Base** | `HardenInstallAcl` | Install Directory ACL Lock | **ON** | Locks `C:\AI-Net-Guard` to Administrators write-only | Restores inheritance after all SYSTEM tasks are removed |

</details>

---

## Release Assets & Supported Environments

### Release Asset Guide

| Release Asset | Purpose |
| :--- | :--- |
| `AI-Net-Guard.exe` | Standalone native Windows WPF configurator (`.NET Framework 4.8`, embeds all scripts and data) |
| `AI-Net-Guard.exe.sha256` | SHA-256 checksum file for verifying `AI-Net-Guard.exe` integrity |
| `Emergency-Rescue.bat` | Standalone offline three-mode rescue entry point (Quick Rescue / Full Uninstall / System Reset) |
| `AI-Net-Guard-portable.zip` | Complete portable bundle containing `AI-Net-Guard.exe`, `.sha256`, `Emergency-Rescue.bat`, all `scripts/`, and docs |

### Environment Support Matrix

| Dimension | Supported & Verified Scope |
| :--- | :--- |
| **Operating System** | Windows 11 (verified on 24H2) and Windows 10 x64 (`StrictNrptDoh` requires Windows 11 / Server 2022+ native DoH) |
| **PowerShell Engines** | Windows PowerShell 5.1 and PowerShell 7.x (dual-engine automated test gates in CI and local builds) |
| **Proxy Clients / Cores** | `v2rayN` 6.x/7.x, `Xray-core`, `sing-box`, `Mihomo` |
| **Privileges** | Read-only audits and `-Status` work non-elevated; deploy, policy apply, rollback, and rescue require Administrator elevation |

---

## Daily Usage & Maintenance

Once deployed, daily usage requires no manual intervention. For CLI status checks or maintenance:

```powershell
# Non-elevated read-only checks (no UAC prompt)
cd C:\AI-Net-Guard
.\scripts\07-mode.ps1 -Status                # Status dashboard: baseline integrity, interrupted op, pending adapters, TUN, ACL
.\scripts\10-sync-node-rule.ps1 -WhatIfOnly  # Preview parsed node IP/ports from v2rayN config.json

# Elevated administration (Run as Administrator)
.\scripts\07-mode.ps1                        # Immediate health check & auto-sync (runs on demand and exits)
.\scripts\07-mode.ps1 -ReplayPendingAdapters # Replay pending GUID-matched DNS/IPv6 restores after reconnecting USB adapters
.\scripts\verify-leak-test.ps1               # End-to-end leak & connectivity acceptance (exit codes: 0 pass / 1 fail / 2 inconclusive / 3 connectivity failed)
.\scripts\12-regression.ps1                  # Full automated regression suite (incl. 10s pktmon capture)
.\scripts\13-harden-acl.ps1 -SyncWorkspace   # Sync scripts\, policy-schema.json & Emergency-Rescue.bat to production dir & re-lock ACLs
.\scripts\09-rollback.ps1                    # Clean uninstall & baseline restore (GUID-matched adapters + pending item report)
```

To exempt specific third-party firewall rules from rogue-allow quarantine, list their rule names in `C:\AI-Net-Guard\backup\allowed-outbound-rules.json` (for example, `["My-Custom-App-Rule", "Tailscale-Outbound-Allow"]`).

---

## Scripts & Repository Layout

| Path | Tracked | Role |
| :--- | :---: | :--- |
| `scripts/` | Yes | Sole source of shipped scripts & [`policy-schema.json`](scripts/policy-schema.json); `gui/build.ps1` packs every file |
| `gui/` | Yes | Native C# WPF configurator (`net48`) and build gate |
| `tests/` | Yes | Build-time and CI dual-engine regression gates (incl. [`test-recovery-reliability.ps1`](tests/test-recovery-reliability.ps1) R01–R16, R18–R21), excluded from `payload.zip` |
| `docs/` | Yes | Design postmortems, [`REPO-LAYOUT.md`](docs/REPO-LAYOUT.md), and [`docs/releases/`](docs/releases) |
| `dist/` `backup/` `logs/` `scratch/` | No | Build artifacts, runtime backups, live logs, and local scratch files |

> For full architectural evolution notes, see [`CURRENT-IMPLEMENTATION.md`](CURRENT-IMPLEMENTATION.md) and [`docs/REPO-LAYOUT.md`](docs/REPO-LAYOUT.md).

<details>
<summary><strong>Expand complete script & component reference (00–19, shared libraries, rescue & build gate)</strong></summary>

| Script / Component | Role |
| :--- | :--- |
| [`scripts/00-audit.ps1`](scripts/00-audit.ps1) | Read-only snapshot of NICs, routes, DNS, IPv6 prefix policy, NTP, firewall, and proxy config |
| [`scripts/01-dns-hardening.ps1`](scripts/01-dns-hardening.ps1) | Static `223.5.5.5` DNS, physical IPv6 unbind, IPv4 precedence, LLMNR/mDNS/NetBIOS/SMHNR off, domestic NTP, BatchId + SHA-256 baseline |
| [`scripts/02-killswitch.ps1`](scripts/02-killswitch.ps1) | `.wfw` backup, `AI-Guard-*` static rules, `DefaultOutboundAction=Block`, verified 45-min rollback safety net |
| [`scripts/03-verify.ps1`](scripts/03-verify.ps1) | Datapath verification (`Proxy=$null` kernel probes, `-WfpCheck`, interactive disconnect test) |
| [`scripts/04-wfp-audit.ps1`](scripts/04-wfp-audit.ps1) | Exports WFP filter tree to audit Xray dynamic filters + `pktmon` capture support |
| [`scripts/05-xray-direct-test.ps1`](scripts/05-xray-direct-test.ps1) | Verifies Xray `ALE_AUTH_CONNECT` permit behavior under `geosite:cn -> direct` |
| [`scripts/06-boot-guard.ps1`](scripts/06-boot-guard.ps1) | Cross-reboot safety net (`-Arm` / `-Remove`) |
| [`scripts/07-mode.ps1`](scripts/07-mode.ps1) | Core controller: event self-healing, multi-core node sync, rogue rule quarantine, `-Status` (incl. baseline integrity) |
| [`scripts/08-commit.ps1`](scripts/08-commit.ps1) | Separated policy/connectivity/egress verification, installs & verifies event tasks (honoring `ZeroResidentMonitor=false`) BEFORE cancelling rollback timer |
| [`scripts/09-rollback.ps1`](scripts/09-rollback.ps1) | Full uninstall with baseline integrity check, GUID-matched DNS/IPv6 restoration, scoped proxy snapshot restore, and pending action report |
| [`scripts/10-sync-node-rule.ps1`](scripts/10-sync-node-rule.ps1) | Manual or `-WhatIfOnly` preview of multi-core node and port rule sync |
| [`scripts/11-geo-cn.ps1`](scripts/11-geo-cn.ps1) | Zero-allocation protobuf parser generating 6,516-prefix [`cn-ipv4.txt`](cn-ipv4.txt) from `geoip.dat` |
| [`scripts/12-regression.ps1`](scripts/12-regression.ps1) | Full regression suite: static state, ACL lock, zero-resident check, fail-closed tests, 10s `pktmon` capture |
| [`scripts/13-harden-acl.ps1`](scripts/13-harden-acl.ps1) | Locks `C:\AI-Net-Guard` DACL to Administrators write-only (`-Undo` and `-SyncWorkspace`) |
| [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) | Declarative orchestrator applying all 17 switches from `policy-schema.json`, saving pre-apply snapshot & step journal |
| [`scripts/15-webrtc-browser-shield.ps1`](scripts/15-webrtc-browser-shield.ps1) | Per-process Chrome/Edge physical UDP block + proxy core STUN/TURN port blocks (`-Apply/-Verify/-Remove/-DryRun`) |
| [`scripts/16-browser-residue.ps1`](scripts/16-browser-residue.ps1) | Cleans uninstalled browser residue (DCBrowser / Firefox) with JSON backup and `-Restore` |
| [`scripts/17-autorepair-task.ps1`](scripts/17-autorepair-task.ps1) | Auto-repair task manager (`-Status` / `-Install` / `-Install -SelfTest` / `-Remove`) |
| [`scripts/18-route-stun-guard.ps1`](scripts/18-route-stun-guard.ps1) | Routing-layer STUN/TURN block (`3478,3479,5349,5350,19302-19309 -> block`) with `guiNDB.db` backup, SHA-256 & WAL guard |
| [`scripts/19-emergency-rescue.ps1`](scripts/19-emergency-rescue.ps1) | Three-tier rescue engine (`Quick` / `Uninstall` / `SystemReset`) preserving inbound policy & backups with separated verification |
| [`scripts/lib-guard-recovery.ps1`](scripts/lib-guard-recovery.ps1) | Shared recovery library: 4-state baseline integrity, GUID adapter planning & ownership ledger, pre-mutation proxy snapshots, incremental operation journal, unified verify, safe commit & rescue engine |
| [`scripts/lib-stun-guard.ps1`](scripts/lib-stun-guard.ps1) | Single definition of the 12-port STUN/TURN set and rule-shadowing analysis (shared by 7 scripts) |
| [`scripts/policy-schema.json`](scripts/policy-schema.json) | Single source of truth for all 17 policies and exit-code contracts |
| [`scripts/verify-leak-test.ps1`](scripts/verify-leak-test.ps1) | End-to-end leak & connectivity acceptance (`0` pass / `1` fail / `2` inconclusive / `3` leak checks pass, connectivity failed) |
| [`Emergency-Rescue.bat`](Emergency-Rescue.bat) | Offline three-mode rescue entry point using Windows built-in tools (interactive menu + non-interactive CLI) |
| [`scripts/align-xray-egress.bat`](scripts/align-xray-egress.bat) | Injects `/32` physical host route to remove dual-core double-hop overhead |
| [`scripts/run-disable-telemetry.bat`](scripts/run-disable-telemetry.bat) | Disables Win11 `DiagTrack` telemetry to stop foreign-IP `connectex 10013` errors |
| [`gui/build.ps1`](gui/build.ps1) | Build gate: ASCII + AST checks → all `tests/` gates → `payload.zip` → exe compile → complete `portable.zip` → parity check |

</details>

---

## Known Security Boundaries

1. **Overseas Traffic Blocked When TUN Drops (Fail-Closed)**: By design, all overseas destinations (GitHub, Google, foreign AI APIs) are dropped at kernel level whenever TUN is offline, while domestic and LAN traffic continue uninterrupted.
2. **Xray Dynamic WFP Layer**: With `autoSystemWfpBlockLeak` enabled, Xray installs an `ALE_AUTH_CONNECT` filter for itself; Windows Firewall governs all other processes. `sing-box` installs no override layer and is fully governed by `AI-Guard-*` rules.
3. **WebRTC & STUN/TURN Scope Limits**: The 12-port STUN/TURN guard does not cover non-standard ports (such as `udp/443`); Edge profiles signed in with a personal Microsoft account do not apply the browser WebRTC policy, leaving the firewall layer as the sole WebRTC defense there.
4. **Domestic Relay Proxies**: Third-party relays hosted on mainland China IPv4 addresses match `AI-Guard-Allow-CN` and route directly.
5. **Captive Portals**: For airport or hotel Wi-Fi portals on overseas IPs or hijacked DNS, run `Emergency-Rescue.bat` and choose **Mode 1 (Quick Connectivity Rescue)** to temporarily release AI-Net-Guard blocks while preserving your original inbound policy and backups, then re-apply protection after login.

---

## License

Released under the [MIT License](LICENSE).
