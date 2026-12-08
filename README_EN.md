<div align="center">

<img src="docs/assets/icon.svg" alt="AI-Net-Guard" width="80" height="80" />

# AI-Net-Guard

**Zero-resident Windows 11 / 10 kernel WFP static firewall, DNS / IPv6 / WebRTC leak shield, and native standalone WPF configurator.**

Built for AI coding agents (`Claude Code` · `Cursor` · `Codex` · `Gemini CLI`) and TUN proxies (`v2rayN` · `Xray` · `sing-box` · `Mihomo`) — `0 MB` idle RAM, `0 ms` fail-closed drop on TUN loss, and line-rate domestic & LAN direct traffic.

[![Release](https://img.shields.io/github/v/release/YOIMIYA66/AI-Net-Guard?style=flat-square&color=3b82f6&label=Release&cacheSeconds=300)](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest)
[![CI Build](https://img.shields.io/github/actions/workflow/status/YOIMIYA66/AI-Net-Guard/ci.yml?branch=main&style=flat-square&label=CI&color=2ea043&cacheSeconds=300)](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-3b82f6?style=flat-square)](LICENSE)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%2024H2-1f232b?style=flat-square&cacheSeconds=300)](#quick-start)
[![Zero Daemon](https://img.shields.io/badge/Resident%20RAM-0%20MB%20%C2%B7%20Zero%20Daemon-059669?style=flat-square)](#zero-resident-event-engine--multi-core-support)

[简体中文](README.md) · **English**

[Why AI-Net-Guard](#why-ai-net-guard) · [Kernel Data Path](#kernel-fail-closed-data-path) · [Quick Start](#quick-start) · [16 Policies](#16-configurable-security-policies) · [Maintenance](#daily-usage--maintenance) · [Scripts & Layout](#scripts--repository-layout) · [Boundaries](#known-security-boundaries)

</div>

---

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>0 ms Kernel WFP Fail-Closed Drop</strong><br />
      Whenever TUN drops or switches nodes, Windows <code>WFP ALE</code> blocks non-whitelisted physical egress immediately while keeping 6,516 collapsed CN IPv4 prefixes and LAN at <code>O(1)</code> line rate.
    </td>
    <td width="50%" valign="top">
      <strong>DNS · IPv6 · WebRTC Full-Path Shield</strong><br />
      Disables <code>SMHNR</code> parallel DNS racing, <code>LLMNR/NetBIOS</code>, and physical IPv6, backed by per-process browser UDP blocks and a routing-layer 12-port STUN/TURN guard.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>0 MB Zero-Resident Event Self-Healing</strong><br />
      No <code>while ($true)</code> polling daemons — wakes exclusively on <code>NetworkProfile</code>, boot, and S3/S0ix resume events, heals in &lt; 90 ms, and exits immediately.
    </td>
    <td width="50%" valign="top">
      <strong>Standalone WPF GUI + Offline Rescue</strong><br />
      Auto-detects <code>v2rayN</code> and active cores (Xray / sing-box / Mihomo), orchestrates 16 declarative policies with EN/ZH toggle, and ships zero-dependency <code>Emergency-Rescue.bat</code>.
    </td>
  </tr>
</table>

---

## Why AI-Net-Guard?

Pairing Windows TUN proxies with AI coding tools routinely exposes three silent failure modes: physical `0.0.0.0/0` default routes leak traffic in **0 ms** when the proxy restarts; Windows `SMHNR` broadcasts plaintext DNS across physical and virtual adapters concurrently; and ~180 built-in or third-party unconstrained `Allow` firewall rules bypass `DefaultOutboundAction=Block`.

| Dimension | Traditional TUN Setup | AI-Net-Guard Shield | Underlying Mechanism |
| :--- | :--- | :--- | :--- |
| **Proxy Crash / TUN Drop** | Instant fallback to raw ISP IP; foreign API calls leak | **0 ms kernel fail-closed drop**; domestic & LAN stay up | Windows Kernel WFP ALE drops non-whitelisted physical outbound flows |
| **DNS Leak & Racing** | Physical NIC and TUN race plaintext DNS queries | **Zero physical plaintext DNS**; locked `223.5.5.5` + SMHNR off | Parallel DNS, LLMNR, and NetBIOS disabled; encrypted DoH in TUN |
| **IPv6 & WebRTC Bypass** | ISP IPv6 / WebRTC STUN bypasses TUN directly | **Physical IPv6 detached + dual-layer STUN/TURN block** | Unbinds physical `ms_tcpip6`, blocks 12 STUN/TURN ports + Chromium policy |
| **Background Overhead** | Resident guard daemons use 50–150 MB RAM | **0 resident processes · 0 MB idle RAM · 0% idle CPU** | Native Windows Event Log Task Scheduler hooks; runs and exits |
| **Dual-Core Relay Lag** | TUN frontend + backend create internal loopback hops | **End-to-end direct physical egress**; zero double-hop | Injects `/32` LPM host routes directly onto the physical adapter |
| **Rogue Rule Drift** | Installers add `interfacetype=any` Allow rules silently | **Structural whitelist audit**; rogue rules quarantined | Single-pass registry audit isolates unconstrained Allow rules |

---

## Kernel Fail-Closed Data Path

Whether TUN is online or crashes unexpectedly, static kernel filtering adapts within **0 ms** with zero background daemons:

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
| **Event-Driven Self-Heal**<br />`AI-Guard-Mode-Event` | Subscribes to `NetworkProfile 10000/10001`, `Power-Troubleshooter 1` / `Kernel-Power 107/507` (S3/S0ix resume), `BootTrigger`, and a 60-min fallback; executes DNS flush, multi-core node sync, rogue rule quarantine, active TUN GUID matching, and dead loopback proxy cleanup in Session 0 (`< 90 ms`), then exits. |
| **Xray Native TUN** | Binds `AI-Guard-Allow-TUN-Alt` (`xray_tun`) and `AI-Guard-Allow-Node-*`; includes the Win11 24H2 Wintun `Error 5: Access is denied` IPv6 fix ([`patches/xray-win11-24h2-tun.patch`](patches/xray-win11-24h2-tun.patch)). |
| **sing-box Native TUN** | Binds `AI-Guard-Allow-TUN` (`singbox_tun`) and static node rules with native L3 capture, port 53 hijack, and Hysteria2 port-hopping ranges. |
| **v2rayN Dual-Core (Rec.)** | `singbox_tun` frontend + `xray.exe` backend; `/32` LPM host routes send Xray sockets directly out the physical NIC to eliminate double-hop loopback overhead. |
| **Mihomo / Clash TUN** | Dynamically detects `mihomo_tun` / `Meta` adapter aliases and binds companion allow rules. |

---

## Quick Start

### One-Click AI Assisted Setup (Safety-First)

Because AI-Net-Guard modifies Windows Firewall (WFP), DNS, and IPv6 settings, paste this safety-guarded prompt into **Claude Code / Codex CLI / Antigravity / Cursor / Qoder CLI** to audit first and confirm before any system change:

```text
Please safely evaluate and assist me in setting up YOIMIYA66/AI-Net-Guard on Windows:

1. Start read-only (modify zero system settings): inspect my Windows version and check whether `v2rayN` / `Xray` / `sing-box` / `Mihomo` is installed with TUN active. Explain the 15 default recommended policies, the 45-minute auto-rollback safety timer (`02-killswitch.ps1 -RollbackMinutes 45`), and the zero-dependency offline `Emergency-Rescue.bat`.
2. Prefer guiding me to download `AI-Net-Guard.exe` and `Emergency-Rescue.bat` from GitHub Releases for GUI deployment. If I explicitly choose CLI setup, clone `https://github.com/YOIMIYA66/AI-Net-Guard.git` and run read-only audits first (`.\scripts\00-audit.ps1` and `.\scripts\04-wfp-audit.ps1`), then summarize findings.
3. Strict guardrails: do NOT mutate Windows Firewall WFP rules, DNS, IPv6 bindings, or directory ACLs without my explicit step-by-step approval and confirming `Emergency-Rescue.bat` is staged.
4. After approved deployment, verify health with the non-elevated read-only check `.\scripts\07-mode.ps1 -Status`.
```

### Option A: Native WPF GUI Configurator (Recommended)

Zero runtime installation, single-file executable:

1. Download `AI-Net-Guard.exe` (or `AI-Net-Guard-portable.zip`) and `Emergency-Rescue.bat` from [GitHub Releases](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest).
2. Double-click `AI-Net-Guard.exe` (prompts once for UAC elevation). It auto-detects `v2rayN`, active proxy cores, and the current TUN adapter.
3. Keep the **Recommended Daily Shield** preset (15 recommended switches ON, strict global NRPT DoH OFF) and click **Deploy / Apply Settings** to capture baselines, deploy to `C:\AI-Net-Guard`, lock ACLs, and register OS event tasks in 1–2 seconds.
4. Built-in utilities include **instant EN/ZH switching**, **Clean TUN (`ProxyEnable=0`) vs System Proxy toggle**, **Sync Nodes**, **Health Check** (with live 10-second `pktmon` DNS capture), **Emergency Rescue**, and **Full Uninstall**.

> [!TIP]
> **Offline Zero-Dependency Rescue**: [`Emergency-Rescue.bat`](Emergency-Rescue.bat) is extracted alongside the app at `C:\AI-Net-Guard\Emergency-Rescue.bat`. It self-elevates without PowerShell dependencies to unlock outbound blocks, restore DHCP DNS, clear dead proxies, and reset Winsock within 5 seconds.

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

# 3. Harden DNS / IPv6 / SMHNR (backs up baseline to backup\baseline.json)
.\scripts\01-dns-hardening.ps1

# 4. Install static firewall rules with 45-minute auto-rollback safety net
.\scripts\02-killswitch.ps1 -RollbackMinutes 45

# 5. Verify datapath and commit (cancels rollback timer, registers event tasks)
.\scripts\03-verify.ps1 -WfpCheck
.\scripts\08-commit.ps1

# 6. Lock down C:\AI-Net-Guard ACLs
.\scripts\13-harden-acl.ps1
```

</details>

---

## 16 Configurable Security Policies

All 16 switches can be toggled in the GUI or applied idempotently from `backup\guard-policy.json` via [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) (15 recommended switches ON by default; `StrictNrptDoh` OFF by default).

<details>
<summary><strong>Expand all 16 policy keys, defaults, and disable behaviors</strong></summary>

| Category | Policy Key | Feature Name | Default | Summary | When Turned OFF |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **1. Traffic & Firewall** | `AllowCnDirect` | Mainland China IPv4 Allowlist | **ON** | 6,516 collapsed CN prefixes route direct at line rate; domestic internet stays up when TUN is off | Strict global fail-closed (domestic blocked when TUN drops) |
| **1. Traffic & Firewall** | `AllowLan` | Local Subnet Access (LAN) | **ON** | Keeps NAS, printers, routers, and LAN devices reachable | Disables `AI-Guard-Allow-LAN` |
| **1. Traffic & Firewall** | `AllowNcsi` | Windows NCSI Probe | **ON** | Allows `13.107.4.52:80` so taskbar avoids false "No Internet" icons | Disables `AI-Guard-Allow-NCSI` |
| **1. Traffic & Firewall** | `QuarantineRogueAllow` | Rogue Outbound Allow Quarantine | **ON** | Detects and isolates unconstrained third-party Allow rules (anti-impersonation) | Stops auto-quarantine and restores isolated rules |
| **2. DNS Shield** | `LockPhysicalDns` | Lock Physical Static DNS (`223.5.5.5`) | **ON** | Prevents ISP DHCP hijacking; safely resolves domestic names when proxy is off | Restores original DHCP or custom DNS from backup |
| **2. DNS Shield** | `DisableSmhnr` | Disable Parallel Multi-Homed DNS | **ON** | Stops physical and virtual adapters from racing DNS queries | Restores default Windows parallel DNS racing |
| **2. DNS Shield** | `DisableLlmnrNetbios` | Disable LLMNR / NetBIOS | **ON** | Stops LAN multicast name queries and spoofing exposure | Restores default LLMNR and NetBIOS settings |
| **2. DNS Shield** | `StrictNrptDoh` | Strict Global NRPT DoH | **OFF** | Forces all DNS to `1.1.1.1` DoH (domestic resolution fails when proxy is off) | Removes `AI-Guard*` NRPT rules |
| **2. DNS Shield** | `BlockWebRtcLeak` | WebRTC STUN/TURN Dual-Layer Shield | **ON** | Blocks 12 STUN/TURN ports (`3478/3479/5349/5350/19302-19309`) on physical NICs and enforces Chrome/Edge `disable_non_proxied_udp` | Disables WebRTC block rules and restores browser policy |
| **3. IPv6 & Dual-Stack** | `DisablePhysicalIpv6` | Unbind Physical NIC IPv6 | **ON** | Prevents apps from bypassing IPv4 TUN via native ISP IPv6 | Restores `ms_tcpip6` binding on physical adapters |
| **3. IPv6 & Dual-Stack** | `PreferIpv4Prefix` | Prefer IPv4 Precedence | **ON** | Eliminates 2–5 s IPv6 timeout stalls in Python / Git / CLI | Restores original `DisabledComponents` and prefix weights |
| **4. Self-Heal & Base** | `ZeroResidentMonitor` | Zero-Resident Event Self-Heal | **ON** | 0 processes, 0 MB idle; wakes on network/boot/resume to heal DNS & rules | Unregisters tasks; retains static firewall only |
| **4. Self-Heal & Base** | `AutoNodeSync` | Multi-Core Node Auto-Sync | **ON** | Tracks `v2rayN` node changes, port hopping, and core switches automatically | Freezes current node rules |
| **4. Self-Heal & Base** | `AutoHealStaleProxy` | Stale Loopback Proxy Cleanup | **ON** | Clears orphaned `127.0.0.1` WinINET proxies after proxy crashes | Skips `HKCU` stale proxy cleanup |
| **4. Self-Heal & Base** | `DomesticNtp` | High-Availability Domestic NTP | **ON** | Uses Ali/Tencent/NTSC time servers to prevent VLESS clock-skew failures | Restores original Windows time server |
| **4. Self-Heal & Base** | `HardenInstallAcl` | Install Directory ACL Lock | **ON** | Locks `C:\AI-Net-Guard` to Administrators write-only | Restores inheritance (`13-harden-acl.ps1 -Undo`) |

</details>

---

## Daily Usage & Maintenance

Once deployed, daily usage requires no manual intervention. For CLI status checks or maintenance:

```powershell
# Non-elevated read-only checks (no UAC prompt)
cd C:\AI-Net-Guard
.\scripts\07-mode.ps1 -Status                # Status dashboard: TUN adapter, core, DNS shield, ACL
.\scripts\10-sync-node-rule.ps1 -WhatIfOnly  # Preview parsed node IP/ports from v2rayN config.json

# Elevated administration (Run as Administrator)
.\scripts\07-mode.ps1                        # Immediate health check & auto-sync (< 100ms)
.\scripts\verify-leak-test.ps1               # End-to-end leak & connectivity acceptance (incl. live STUN probe)
.\scripts\12-regression.ps1                  # Full automated regression suite (incl. 10s pktmon capture)
.\scripts\13-harden-acl.ps1 -SyncWorkspace   # Sync scripts\*.ps1 to production directory & re-lock ACLs
.\scripts\09-rollback.ps1                    # Clean uninstall & factory Windows baseline restore
```

To exempt specific third-party firewall rules from rogue-allow quarantine, list their rule names in `C:\AI-Net-Guard\backup\allowed-outbound-rules.json` (for example, `["My-Custom-App-Rule", "Tailscale-Outbound-Allow"]`).

---

## Scripts & Repository Layout

| Path | Tracked | Role |
| :--- | :---: | :--- |
| `scripts/` | Yes | Sole source of shipped scripts; `gui/build.ps1` packs every `*.ps1` |
| `gui/` | Yes | Native C# WPF configurator (`net48`) and build gate |
| `tests/` | Yes | Build-time regression ([`test-stun-ports.ps1`](tests/test-stun-ports.ps1)), excluded from `payload.zip` |
| `docs/` | Yes | Design postmortems, [`REPO-LAYOUT.md`](docs/REPO-LAYOUT.md), and [`docs/releases/`](docs/releases) |
| `dist/` `backup/` `logs/` `scratch/` | No | Build artifacts, runtime backups, live logs, and local scratch files |

> For full architectural evolution notes, see [`CURRENT-IMPLEMENTATION.md`](CURRENT-IMPLEMENTATION.md) and [`docs/REPO-LAYOUT.md`](docs/REPO-LAYOUT.md).

<details>
<summary><strong>Expand complete script & component reference (00–18, shared libraries, rescue & build gate)</strong></summary>

| Script / Component | Role |
| :--- | :--- |
| [`scripts/00-audit.ps1`](scripts/00-audit.ps1) | Read-only snapshot of NICs, routes, DNS, IPv6 prefix policy, NTP, firewall, and proxy config |
| [`scripts/01-dns-hardening.ps1`](scripts/01-dns-hardening.ps1) | Static `223.5.5.5` DNS, physical IPv6 unbind, IPv4 precedence, LLMNR/NetBIOS/SMHNR off, domestic NTP |
| [`scripts/02-killswitch.ps1`](scripts/02-killswitch.ps1) | `.wfw` backup, `AI-Guard-*` static rules, `DefaultOutboundAction=Block`, 45-min rollback safety net |
| [`scripts/03-verify.ps1`](scripts/03-verify.ps1) | Datapath verification (`Proxy=$null` kernel probes, `-WfpCheck`, interactive disconnect test) |
| [`scripts/04-wfp-audit.ps1`](scripts/04-wfp-audit.ps1) | Exports WFP filter tree to audit Xray dynamic filters + `pktmon` capture support |
| [`scripts/05-xray-direct-test.ps1`](scripts/05-xray-direct-test.ps1) | Verifies Xray `ALE_AUTH_CONNECT` permit behavior under `geosite:cn -> direct` |
| [`scripts/06-boot-guard.ps1`](scripts/06-boot-guard.ps1) | Cross-reboot safety net (`-Arm` / `-Remove`) |
| [`scripts/07-mode.ps1`](scripts/07-mode.ps1) | Core controller: event self-healing, multi-core node sync, rogue rule quarantine, `-Status` |
| [`scripts/08-commit.ps1`](scripts/08-commit.ps1) | Verifies invariants, cancels 45-min rollback timer, registers `AI-Guard-Mode-Event` & fallback |
| [`scripts/09-rollback.ps1`](scripts/09-rollback.ps1) | Full uninstall restoring original firewall, quarantined rules, DNS/IPv6/NTP, and clearing tasks |
| [`scripts/10-sync-node-rule.ps1`](scripts/10-sync-node-rule.ps1) | Manual or `-WhatIfOnly` preview of multi-core node and port rule sync |
| [`scripts/11-geo-cn.ps1`](scripts/11-geo-cn.ps1) | Zero-allocation protobuf parser generating 6,516-prefix [`cn-ipv4.txt`](cn-ipv4.txt) from `geoip.dat` |
| [`scripts/12-regression.ps1`](scripts/12-regression.ps1) | Full regression suite: static state, ACL lock, 0 MB footprint, fail-closed tests, 10s `pktmon` capture |
| [`scripts/13-harden-acl.ps1`](scripts/13-harden-acl.ps1) | Locks `C:\AI-Net-Guard` DACL to Administrators write-only (`-Undo` and `-SyncWorkspace`) |
| [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) | Declarative orchestrator applying all 16 switches idempotently from `backup\guard-policy.json` |
| [`scripts/15-webrtc-browser-shield.ps1`](scripts/15-webrtc-browser-shield.ps1) | Per-process Chrome/Edge physical UDP block + proxy core STUN/TURN port blocks (`-Apply/-Verify/-Remove/-DryRun`) |
| [`scripts/16-browser-residue.ps1`](scripts/16-browser-residue.ps1) | Cleans uninstalled browser residue (DCBrowser / Firefox) with JSON backup and `-Restore` |
| [`scripts/17-autorepair-task.ps1`](scripts/17-autorepair-task.ps1) | Auto-repair task manager (`-Status` / `-Install` / `-Install -SelfTest` / `-Remove`) |
| [`scripts/18-route-stun-guard.ps1`](scripts/18-route-stun-guard.ps1) | Routing-layer STUN/TURN block (`3478,3479,5349,5350,19302-19309 -> block`) with `guiNDB.db` backup, SHA-256 & WAL guard |
| [`scripts/lib-stun-guard.ps1`](scripts/lib-stun-guard.ps1) | Single definition of the 12-port STUN/TURN set and rule-shadowing analysis (shared by 7 scripts) |
| [`scripts/verify-leak-test.ps1`](scripts/verify-leak-test.ps1) | End-to-end leak & connectivity acceptance with B1 live STUN probe semantics (`0` pass / `1` fail / `2` inconclusive) |
| [`Emergency-Rescue.bat`](Emergency-Rescue.bat) | Pure-batch self-elevating offline rescue script |
| [`scripts/align-xray-egress.bat`](scripts/align-xray-egress.bat) | Injects `/32` physical host route to remove dual-core double-hop overhead |
| [`scripts/run-disable-telemetry.bat`](scripts/run-disable-telemetry.bat) | Disables Win11 `DiagTrack` telemetry to stop foreign-IP `connectex 10013` errors |
| [`gui/build.ps1`](gui/build.ps1) | Build gate: ASCII + AST checks → `tests/` regression → `payload.zip` → exe compile |

</details>

---

## Known Security Boundaries

1. **Overseas Traffic Blocked When TUN Drops (Fail-Closed)**: By design, all overseas destinations (GitHub, Google, foreign AI APIs) are dropped at kernel level whenever TUN is offline, while domestic and LAN traffic continue uninterrupted.
2. **Xray Dynamic WFP Layer**: With `autoSystemWfpBlockLeak` enabled, Xray installs an `ALE_AUTH_CONNECT` filter for itself; Windows Firewall governs all other processes. `sing-box` installs no override layer and is fully governed by `AI-Guard-*` rules.
3. **Domestic Relay Proxies**: Third-party relays hosted on mainland China IPv4 addresses match `AI-Guard-Allow-CN` and route directly.
4. **Captive Portals**: Airport or hotel Wi-Fi portals on overseas IPs or hijacked DNS may require temporarily running `Emergency-Rescue.bat` or `09-rollback.ps1` during login, then re-enabling protection.

---

## License

Released under the [MIT License](LICENSE).
