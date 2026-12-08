<div align="center">

<img src="docs/assets/icon.svg" alt="AI-Net-Guard" width="80" height="80" />

# AI-Net-Guard

**Windows 11 / 10 原生内核级 WFP 静态防线、DNS / IPv6 / WebRTC 零泄漏护盾与零常驻单文件配置中心。**

专为 AI 编程智能体（`Claude Code` · `Cursor` · `Codex` · `Gemini CLI`）与 TUN 代理（`v2rayN` · `Xray` · `sing-box` · `Mihomo`）打造——`0 MB` 待机内存、`0 ms` 断网硬熔断、国内与局域网满速直连。

[![Release](https://img.shields.io/github/v/release/YOIMIYA66/AI-Net-Guard?style=flat-square&color=3b82f6&label=Release&cacheSeconds=300)](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest)
[![CI Build](https://img.shields.io/github/actions/workflow/status/YOIMIYA66/AI-Net-Guard/ci.yml?branch=main&style=flat-square&label=CI&color=2ea043&cacheSeconds=300)](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-3b82f6?style=flat-square)](LICENSE)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%2024H2-1f232b?style=flat-square&cacheSeconds=300)](#快速上手)
[![Zero Daemon](https://img.shields.io/badge/Resident%20RAM-0%20MB%20%C2%B7%20Zero%20Daemon-059669?style=flat-square)](#零常驻事件引擎与多内核兼容)

**简体中文** · [English](README_EN.md)

[核心痛点](#核心设计与痛点对比) · [内核数据流](#内核级零泄漏数据流) · [快速上手](#快速上手) · [16 项策略](#16-项可配置防护策略) · [日常运维](#日常维护与常用命令) · [脚本索引](#工程脚本与目录索引) · [安全边界](#已知安全边界)

</div>

---

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>0 ms 内核态 WFP 硬熔断</strong><br />
      TUN 断开或节点切换瞬间由 Windows 内核 <code>WFP ALE</code> 直接丢弃非白名单物理出站；6,516 条聚合大陆 IPv4 与局域网保持 <code>O(1)</code> 线速直连。
    </td>
    <td width="50%" valign="top">
      <strong>DNS · IPv6 · WebRTC 全链路防泄漏</strong><br />
      关闭并行抢答 <code>SMHNR</code>、<code>LLMNR/NetBIOS</code> 与物理 IPv6，叠加浏览器进程级 UDP 封锁与路由层 12 端口 STUN/TURN 兜底。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>0 MB 零常驻事件驱动自愈</strong><br />
      无 <code>while ($true)</code> 守护进程；订阅 <code>NetworkProfile</code>、开机与 S3/S0ix 唤醒事件，单次自愈 &lt; 90 ms 跑完即退。
    </td>
    <td width="50%" valign="top">
      <strong>单文件原生 WPF 配置中心 + 离线脱困</strong><br />
      自动探测 <code>v2rayN</code> 与多内核（Xray / sing-box / Mihomo），支持 16 项策略可视化编排、中英双语切换与零依赖 <code>Emergency-Rescue.bat</code>。
    </td>
  </tr>
</table>

---

## 核心设计与痛点对比

在 Windows 上配合 TUN 代理使用 AI 编程工具时，常见三类静默泄漏：物理网卡 `0.0.0.0/0` 路由在代理崩溃时 **0 ms 回退直连**；Windows 智能多宿主解析（`SMHNR`）向物理网卡并发广播明文 DNS；以及系统内置与第三方软件写入的未受限 `Allow` 规则破坏防火墙闭环。

| 核心维度 | 传统 TUN 裸奔代理 | AI-Net-Guard 护航方案 | 底层机制 |
| :--- | :--- | :--- | :--- |
| **代理崩溃 / TUN 断开** | 瞬间降级物理网卡直连，真实 IP 与海外 API 暴露 | **0 ms 内核级硬阻断**，仅保留国内与局域网直通 | Windows 内核 WFP ALE 丢弃一切非白名单物理出站 |
| **DNS 泄漏与抢答** | 物理网卡与 TUN 并发广播明文 DNS | **物理明文 DNS 归零**，锁定 `223.5.5.5` + 关闭 SMHNR | 禁用并行 DNS、LLMNR/NetBIOS，TUN 内加密 DoH |
| **IPv6 与 WebRTC** | 运营商 IPv6 / STUN 绕过 TUN 暴露真实 IP | **物理 IPv6 切断 + 进程/路由双层 STUN 封锁** | 解绑物理 `ms_tcpip6`，封锁 12 端口 STUN/TURN + Chromium 策略 |
| **后台资源开销** | 常驻 Guard 守护进程占用 50–150 MB 内存 | **0 常驻进程 · 0 MB 待机内存 · 0% 待机 CPU** | Windows Event Log 原生事件唤醒，跑完即退 |
| **双核心架构延迟** | TUN 前端与后端产生内部回环二跳中继 | **端到端物理直出**，消除二跳开销 | 物理网卡动态注入高优先级 `/32` 主机明细路由（LPM） |
| **防冒名规则穿透** | 第三方软件添加 `interfacetype=any` 放行规则绕过防御 | **结构体白名单强校验**，无约束规则自动隔离 | 注册表单遍审计，隔离未受限的伪装 Allow 规则 |

---

## 内核级零泄漏数据流

无论 TUN 处于在线加密状态，还是代理核心崩溃离线瞬间，静态内核规则均在 **0 ms** 内生效，无需任何后台进程介入：

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/datapath-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/datapath-zh-light.svg" />
    <img src="docs/assets/datapath-zh-light.svg" alt="AI-Net-Guard 内核 WFP 静态防线与零泄漏数据流" width="100%" />
  </picture>
</p>

<sub>自动适配 GitHub 深色 / 浅色模式。</sub>

### 零常驻事件引擎与多内核兼容

| 架构模块 | 工作机制与覆盖范围 |
| :--- | :--- |
| **事件驱动自愈引擎**<br />`AI-Guard-Mode-Event` | 订阅 `NetworkProfile 10000/10001`（网络切换）、`Power-Troubleshooter 1` / `Kernel-Power 107/507`（S3/S0ix 唤醒）、`BootTrigger` 及 60 分钟低频兜底；在 Session 0 依次完成 DNS 缓存冲洗、节点规则热同步、无约束 Allow 规则隔离、活跃 TUN GUID 匹配与死系统代理清理，耗时 `< 90 ms` 后立即退出。 |
| **Xray 原生 TUN** | 绑定 `AI-Guard-Allow-TUN-Alt`（`xray_tun`）与 `AI-Guard-Allow-Node-*`；附带 Win11 24H2 Wintun `Error 5: Access is denied` IPv6 修复补丁（[`patches/xray-win11-24h2-tun.patch`](patches/xray-win11-24h2-tun.patch)）。 |
| **sing-box 原生 TUN** | 绑定 `AI-Guard-Allow-TUN`（`singbox_tun`）与静态节点放行规则，原生支持 L3 捕获与 53 端口劫持，兼容 Hysteria2 端口跳跃范围。 |
| **v2rayN 双核心（推荐）** | `singbox_tun` 前端捕获 + `xray.exe` 后端出站；通过物理网卡 `/32` LPM 主机路由让 Xray 物理直出远端节点，消除内部二跳回环延迟。 |
| **Mihomo / Clash TUN** | 动态识别 `mihomo_tun` / `Meta` 适配器别名并自动绑定放行规则。 |

---

## 快速上手

### 一键复制给 AI 辅助部署（安全优先）

涉及系统防火墙（WFP）、DNS 与 IPv6 修改，建议复制以下带安全边界的提示词给 **Claude Code / Codex CLI / Antigravity / Cursor / Qoder CLI**，先只读体检再由你确认执行：

```text
请帮我在 Windows 本机安全评估并辅助部署 YOIMIYA66/AI-Net-Guard：

1. 先执行只读检查（不修改任何系统设置）：确认 Windows 版本、是否已有 `v2rayN` / `Xray` / `sing-box` / `Mihomo` 且开启 TUN 模式，并说明本项目的 15 项默认策略、45 分钟自动回滚定时器（`02-killswitch.ps1 -RollbackMinutes 45`）以及离线零依赖脱困脚本 `Emergency-Rescue.bat`。
2. 优先引导我从 GitHub Releases 下载单文件 `AI-Net-Guard.exe` 与 `Emergency-Rescue.bat` 通过 GUI 部署；如我明确选择命令行部署，则克隆 `https://github.com/YOIMIYA66/AI-Net-Guard.git` 并先运行只读审计 `.\scripts\00-audit.ps1` 与 `.\scripts\04-wfp-audit.ps1`，把审计结果汇报给我。
3. 严格安全边界：在获得我明确确认且已准备好 `Emergency-Rescue.bat` 前，绝不擅自修改 Windows 防火墙 WFP 规则、DNS、IPv6 绑定或目录 ACL。
4. 仅在我逐步确认后，才协助执行部署脚本并在完成后运行免提权只读检查 `.\scripts\07-mode.ps1 -Status` 验证健康状态。
```

### 方式 A：原生 GUI 桌面配置中心（推荐）

无需安装运行时，单文件双击即用：

1. 前往 [Releases](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest) 下载 `AI-Net-Guard.exe`（或 `AI-Net-Guard-portable.zip`）与 `Emergency-Rescue.bat`。
2. 双击运行 `AI-Net-Guard.exe`（触发一次 UAC 管理员授权），自动探测 `v2rayN` 路径、活跃代理核心与 TUN 虚拟网卡。
3. 使用默认的 **推荐日常防御预设**（15 项推荐防护开启，严格全局 NRPT DoH 关闭），点击 **「一键部署 / 应用当前配置」**，1–2 秒内完成基线备份、部署至 `C:\AI-Net-Guard`、ACL 锁定与事件任务注册。
4. GUI 内置 **中英双语即时切换**、**纯 TUN 模式（`ProxyEnable=0`）与系统代理切换**、**立即同步节点**、**一键健康体检**（含 10 秒实机 `pktmon` DNS 抓包）、**应急脱困** 与 **一键完整卸载**。

> [!TIP]
> **离线零依赖脱困工具**：[`Emergency-Rescue.bat`](Emergency-Rescue.bat) 随 `AI-Net-Guard.exe` 解压至 `C:\AI-Net-Guard\Emergency-Rescue.bat`。纯原生批处理脚本、自动提权，不依赖 PowerShell 即可在 5 秒内清除出站阻断、恢复 DHCP DNS、清空死代理并冲洗 Winsock。

<details>
<summary><strong>方式 B：CLI 命令行自动化部署（带 45 分钟自动回滚安全网）</strong></summary>

打开管理员 PowerShell（`Win + X -> Terminal (Admin)`）：

```powershell
# 1. 部署工作目录
Copy-Item -Path .\AI-Net-Guard -Destination C:\AI-Net-Guard -Recurse -Force
cd C:\AI-Net-Guard

# 2. 启动 v2rayN 并开启 TUN，执行只读基线审计
.\scripts\00-audit.ps1
.\scripts\04-wfp-audit.ps1

# 3. DNS / IPv6 / SMHNR 加固（自动备份至 backup\baseline.json）
.\scripts\01-dns-hardening.ps1

# 4. 部署内核防火墙静态规则，并挂载 45 分钟自动回滚定时器
.\scripts\02-killswitch.ps1 -RollbackMinutes 45

# 5. 验证出站通道并正式固化（取消回滚定时器并注册事件任务）
.\scripts\03-verify.ps1 -WfpCheck
.\scripts\08-commit.ps1

# 6. 锁定 C:\AI-Net-Guard 目录 ACL 权限
.\scripts\13-harden-acl.ps1
```

</details>

---

## 16 项可配置防护策略

所有 16 项策略均可在 GUI 中可视化勾选，或通过 `backup\guard-policy.json` 与 [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) 幂等编排（默认开启 15 项推荐策略，严格全局 NRPT DoH 默认关闭）。

<details>
<summary><strong>展开查看全部 16 项策略键值、默认状态与关闭行为</strong></summary>

| 策略分类 | 策略键值 | 功能名称 | 默认 | 安全与业务释义 | 关闭时行为 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **1. 流量与防火墙** | `AllowCnDirect` | 中国大陆 IPv4 直连白名单 | **ON** | 6,516 条聚合大陆 IPv4 满速直连；关代理时国内不断网 | 严格全局熔断（TUN 断开时国内亦切断） |
| **1. 流量与防火墙** | `AllowLan` | 局域网设备互访 | **ON** | 允许访问同局域网 NAS、打印机、投屏与路由器 | 禁用 `AI-Guard-Allow-LAN` |
| **1. 流量与防火墙** | `AllowNcsi` | Windows 联网图标探针 | **ON** | 放行 `13.107.4.52:80`，避免任务栏误报无网络 | 禁用 `AI-Guard-Allow-NCSI` |
| **1. 流量与防火墙** | `QuarantineRogueAllow` | 第三方无约束放行规则隔离 | **ON** | 自动检测并隔离未受限 Allow 规则（含防前缀冒名） | 停止自动隔离并恢复被隔离规则 |
| **2. DNS 防护** | `LockPhysicalDns` | 物理网卡静态 DNS (`223.5.5.5`) | **ON** | 防止运营商 DHCP DNS 劫持，关代理安全解析国内域名 | 还原备份中的原始 DHCP/自定义 DNS |
| **2. DNS 防护** | `DisableSmhnr` | 禁用并行多宿主 DNS (`SMHNR`) | **ON** | 阻止物理与虚拟网卡并发抢答，物理明文查询归零 | 恢复 Windows 默认并行解析 |
| **2. DNS 防护** | `DisableLlmnrNetbios` | 禁用 LLMNR / NetBIOS | **ON** | 防止域名查询广播至局域网并免疫局域网欺骗 | 恢复默认多播与 NetBIOS 设置 |
| **2. DNS 防护** | `StrictNrptDoh` | 严格全局 NRPT DoH | **OFF** | 强制全系统走 `1.1.1.1` DoH（关代理后国内无法解析） | 移除 `AI-Guard*` NRPT 策略 |
| **2. DNS 防护** | `BlockWebRtcLeak` | WebRTC STUN/TURN 双重盾 | **ON** | 物理网卡封锁 12 端口 STUN/TURN（3478/3479/5349/5350/19302-19309）并锁定 Chrome/Edge `disable_non_proxied_udp` | 禁用拦截规则并恢复浏览器策略 |
| **3. IPv6 双栈** | `DisablePhysicalIpv6` | 禁用物理网卡 IPv6 绑定 | **ON** | 防止应用经运营商原生 IPv6 绕过 IPv4 TUN 直连海外 | 恢复物理网卡 `ms_tcpip6` 绑定 |
| **3. IPv6 双栈** | `PreferIpv4Prefix` | 提升 IPv4 寻址优先级 | **ON** | 消除 Python / Git / CLI 等待 IPv6 超时的 2–5 秒卡顿 | 恢复原始 `DisabledComponents` 与前缀表 |
| **4. 自愈基座** | `ZeroResidentMonitor` | 零内存事件触发自愈 | **ON** | 0 进程、0 MB 待机；网络切换/开机/唤醒毫秒级自检 | 注销计划任务，仅保留静态防火墙 |
| **4. 自愈基座** | `AutoNodeSync` | 多内核节点与端口热同步 | **ON** | `v2rayN` 切节点、端口跳跃或换核时自动放行新节点 | 冻结当前节点规则，停止跟踪配置 |
| **4. 自愈基座** | `AutoHealStaleProxy` | 残留死系统代理自动清理 | **ON** | 代理崩溃后自动清理失效 `127.0.0.1` 代理 | 不自动清理 `HKCU` 系统代理 |
| **4. 自愈基座** | `DomesticNtp` | 国内高可用 NTP 校时 | **ON** | 配置阿里/腾讯/国家授时中心，防止时钟偏差致 VLESS 失败 | 恢复原始 Windows 时间服务器 |
| **4. 自愈基座** | `HardenInstallAcl` | 安装目录 ACL 防篡改 | **ON** | 锁定 `C:\AI-Net-Guard` 为管理员只写，防非提权篡改 | 运行 `13-harden-acl.ps1 -Undo` 恢复继承 |

</details>

---

## 日常维护与常用命令

部署完成后日常无需人工干预；如需命令行检查或维护：

```powershell
# 普通用户 / IDE 终端只读检查（免 UAC）
cd C:\AI-Net-Guard
.\scripts\07-mode.ps1 -Status                # 查看防御健康状态、活跃 TUN、DNS 护盾与 ACL
.\scripts\10-sync-node-rule.ps1 -WhatIfOnly  # 预检 v2rayN 当前配置中的节点 IP 与端口

# 管理员终端运维命令
.\scripts\07-mode.ps1                        # 立即执行一次健康检查与自愈同步（< 100ms）
.\scripts\verify-leak-test.ps1               # 端到端泄露与连通性验收（含 4b 出口比对与活体 STUN 探针）
.\scripts\12-regression.ps1                  # 全量自动化回归测试套件（含 10s 实机 pktmon DNS 抓包）
.\scripts\13-harden-acl.ps1 -SyncWorkspace   # 从仓库同步最新 scripts\*.ps1 至生产目录并重新加固 ACL
.\scripts\09-rollback.ps1                    # 完整卸载防护，还原 Windows 出厂网络基线
```

如需为特定工具放行出站规则，在 `C:\AI-Net-Guard\backup\allowed-outbound-rules.json` 中添加规则名白名单（如 `["My-Custom-App-Rule", "Tailscale-Outbound-Allow"]`）。

---

## 工程脚本与目录索引

| 路径 | 入库 | 职责 |
| :--- | :---: | :--- |
| `scripts/` | 是 | 唯一发行脚本源，`gui/build.ps1` 自动打包全部 `*.ps1` |
| `gui/` | 是 | 原生 C# WPF 配置中心（`.NET Framework 4.8`）与构建门禁 |
| `tests/` | 是 | 构建期回归断言（[`test-stun-ports.ps1`](tests/test-stun-ports.ps1)），**不打入 `payload.zip`** |
| `docs/` | 是 | 技术复盘、[`REPO-LAYOUT.md`](docs/REPO-LAYOUT.md) 与 [`docs/releases/`](docs/releases) 发布说明 |
| `dist/` `backup/` `logs/` `scratch/` | 否 | 构建产物、运行时备份、活体日志与本地调试脚本 |

> 完整架构演进与技术复盘见 [`CURRENT-IMPLEMENTATION.md`](CURRENT-IMPLEMENTATION.md)，目录边界见 [`docs/REPO-LAYOUT.md`](docs/REPO-LAYOUT.md)。

<details>
<summary><strong>展开查看全部脚本与组件明细（00–18、验收库、脱困脚本与构建门禁）</strong></summary>

| 脚本 / 组件 | 功能说明 |
| :--- | :--- |
| [`scripts/00-audit.ps1`](scripts/00-audit.ps1) | 只读状态快照（网卡、路由、DNS、IPv6 前缀表、NTP、防火墙与代理配置） |
| [`scripts/01-dns-hardening.ps1`](scripts/01-dns-hardening.ps1) | 静态 `223.5.5.5` DNS、断物理 IPv6、IPv4 优先、关 LLMNR/NetBIOS/SMHNR、国内 NTP |
| [`scripts/02-killswitch.ps1`](scripts/02-killswitch.ps1) | 备份 `.wfw`、部署 `AI-Guard-*` 静态规则、`DefaultOutboundAction=Block` 与 45 分钟回滚网 |
| [`scripts/03-verify.ps1`](scripts/03-verify.ps1) | 出站通道多维验证（`Proxy=$null` 直连探测、`-WfpCheck`、断网测试） |
| [`scripts/04-wfp-audit.ps1`](scripts/04-wfp-audit.ps1) | 导出 WFP Filter 树，审计 Xray 动态过滤器，支持 `pktmon` 抓包排查 |
| [`scripts/05-xray-direct-test.ps1`](scripts/05-xray-direct-test.ps1) | 验证 Xray `geosite:cn -> direct` 下的 `ALE_AUTH_CONNECT` 内核放行行为 |
| [`scripts/06-boot-guard.ps1`](scripts/06-boot-guard.ps1) | 跨重启安全网（`-Arm` 预置 / `-Remove` 移除） |
| [`scripts/07-mode.ps1`](scripts/07-mode.ps1) | 核心调度中枢：事件自愈、多内核节点热同步、防冒名规则隔离、免提权 `-Status` |
| [`scripts/08-commit.ps1`](scripts/08-commit.ps1) | 校验不变量、注销 45 分钟回滚定时器、注册 `AI-Guard-Mode-Event` 与兜底任务 |
| [`scripts/09-rollback.ps1`](scripts/09-rollback.ps1) | 完整复原卸载：还原原始防火墙、被隔离规则、DNS/IPv6/NTP 并注销任务 |
| [`scripts/10-sync-node-rule.ps1`](scripts/10-sync-node-rule.ps1) | 手动或 `-WhatIfOnly` 预检多内核节点与端口防火墙规则同步 |
| [`scripts/11-geo-cn.ps1`](scripts/11-geo-cn.ps1) | 流式解析 `geoip.dat` 并聚合生成 6,516 行的 [`cn-ipv4.txt`](cn-ipv4.txt) |
| [`scripts/12-regression.ps1`](scripts/12-regression.ps1) | 全量自动化回归套件（静态规则、ACL、0 MB 特征、TUN 熔断、10 秒 `pktmon` 抓包） |
| [`scripts/13-harden-acl.ps1`](scripts/13-harden-acl.ps1) | 生产目录 ACL 防篡改锁定（支持 `-Undo` 与 `-SyncWorkspace`） |
| [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) | 声明式策略编排器：幂等应用 `backup\guard-policy.json` 中的 16 项策略 |
| [`scripts/15-webrtc-browser-shield.ps1`](scripts/15-webrtc-browser-shield.ps1) | 浏览器进程级（Chrome/Edge）物理 UDP 封锁 + 代理核心 STUN/TURN 端口封锁（`-Apply/-Verify/-Remove/-DryRun`） |
| [`scripts/16-browser-residue.ps1`](scripts/16-browser-residue.ps1) | 清理已卸载浏览器（DCBrowser / Firefox）注册表与孤儿目录残留（JSON 备份 + `-Restore`） |
| [`scripts/17-autorepair-task.ps1`](scripts/17-autorepair-task.ps1) | 自愈计划任务管理器（`-Status` / `-Install` / `-Install -SelfTest` / `-Remove`） |
| [`scripts/18-route-stun-guard.ps1`](scripts/18-route-stun-guard.ps1) | 路由层 STUN/TURN 封锁（`3478,3479,5349,5350,19302-19309 -> block`），带 `guiNDB.db` 备份、SHA-256 与 WAL 安全拒写 |
| [`scripts/lib-stun-guard.ps1`](scripts/lib-stun-guard.ps1) | 12 端口 STUN/TURN 唯一定义与前置规则遮蔽分析库（7 个脚本共用，缺库硬停） |
| [`scripts/verify-leak-test.ps1`](scripts/verify-leak-test.ps1) | 端到端泄露与连通性验收（B1 语义活体 STUN 探针，退出码 `0` 过 / `1` 失败 / `2` 不可判定） |
| [`Emergency-Rescue.bat`](Emergency-Rescue.bat) | 零依赖、自提权离线一键应急脱困脚本 |
| [`scripts/align-xray-egress.bat`](scripts/align-xray-egress.bat) | 注入物理网卡 `/32` 主机路由，消除双核二跳开销 |
| [`scripts/run-disable-telemetry.bat`](scripts/run-disable-telemetry.bat) | 关闭 Win11 `DiagTrack` 遥测，消除海外遥测拦截 `connectex 10013` 报错 |
| [`gui/build.ps1`](gui/build.ps1) | 构建总门禁：ASCII + AST 校验 → `tests/` 回归 → 打包 `payload.zip` → 编译 exe |

</details>

---

## 已知安全边界

1. **TUN 离线时所有境外直连默认丢弃（Fail-Closed）**：代理断开时 GitHub、Google、境外 AI API 均由内核硬丢弃；大陆直连与本地局域网不受影响。
2. **Xray 动态 WFP 过滤层**：启用 `autoSystemWfpBlockLeak` 时，Xray 为自身安装 `ALE_AUTH_CONNECT` 过滤驱动；其余进程由 Windows 防火墙严格管控，`sing-box` 则完全受 AI-Net-Guard 规则约束。
3. **国内 IP 反代节点**：部署在大陆公网 IP 的第三方中转服务会命中 `AI-Guard-Allow-CN` 走直连。
4. **机场 / 酒店强制认证门户（Captive Portals）**：若认证页位于境外 IP 或依赖私有 DNS 劫持，可在认证期间临时使用 `Emergency-Rescue.bat` 或 `09-rollback.ps1`，认证完成后重新开启。

---

## 开源许可证

本项目基于 [MIT License](LICENSE) 开源。
