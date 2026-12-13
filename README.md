<div align="center">

<img src="docs/assets/icon.svg" alt="AI-Net-Guard" width="80" height="80" />

# AI-Net-Guard

**Windows 11 / 10 原生内核级 WFP 静态防线、DNS / IPv6 / WebRTC 防泄漏护盾与无常驻单文件配置中心。**

专为 AI 编程智能体（`Claude Code` · `Cursor` · `Codex` · `Gemini CLI`）与 TUN 代理（`v2rayN` · `Xray` · `sing-box` · `Mihomo`）打造——无常驻后台进程、静态内核 WFP 规则持续生效、国内与局域网直连。

[![Release](https://flat.badgen.net/github/release/YOIMIYA66/AI-Net-Guard?label=Release&color=3b82f6)](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest)
[![CI Build](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/YOIMIYA66/AI-Net-Guard/actions/workflows/ci.yml)
[![License: MIT](docs/assets/badges/license.svg)](LICENSE)
[![Windows](docs/assets/badges/windows.svg)](#快速上手)
[![Zero Daemon](docs/assets/badges/zero-daemon.svg)](#无常驻事件引擎与多内核兼容)

**简体中文** · [English](README_EN.md)

[核心痛点](#核心设计与痛点对比) · [内核数据流](#内核级静态防泄漏数据流) · [快速上手](#快速上手) · [17 项策略](#17-项可配置策略) · [发行文件与环境](#发行文件与支持环境) · [日常运维](#日常维护与常用命令) · [脚本索引](#工程脚本与目录索引) · [安全边界](#已知安全边界)

</div>

---

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>静态内核 WFP 规则持续生效</strong><br />
      TUN 断开或节点切换时无需等待用户态进程响应，由 Windows 内核 <code>WFP ALE</code> 直接丢弃非白名单物理出站；6,516 条聚合大陆 IPv4 与局域网通过 Windows WFP 有状态流缓存直接转发。
    </td>
    <td width="50%" valign="top">
      <strong>DNS · IPv6 · WebRTC 多层防泄漏</strong><br />
      关闭并行抢答 <code>SMHNR</code>、<code>LLMNR/mDNS/NetBIOS</code> 与物理 IPv6，叠加浏览器进程级 UDP 封锁、Chromium 策略与路由层 12 端口 STUN/TURN 规则（适用边界见下方安全边界与验证退出码）。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>无常驻后台进程（按事件触发自愈）</strong><br />
      空闲时无常驻后台进程；仅在 <code>NetworkProfile</code>、开机与 S3/S0ix 唤醒事件触发时由计划任务启动检查和修复，完成后即退出。
    </td>
    <td width="50%" valign="top">
      <strong>单文件原生 WPF 配置中心 + 三级离线恢复</strong><br />
      自动探测 <code>v2rayN</code> 与多内核（Xray / sing-box / Mihomo），支持 17 项策略编排（16 项防泄漏/自愈 + 1 项自动系统代理偏好）、中英双语切换与分级离线恢复工具 <code>Emergency-Rescue.bat</code>。
    </td>
  </tr>
</table>

---

## 核心设计与痛点对比

在 Windows 上配合 TUN 代理使用 AI 编程工具时，常见三类静默泄漏：物理网卡 `0.0.0.0/0` 路由在代理崩溃时立即回退直连；Windows 智能多宿主解析（`SMHNR`）向物理网卡并发广播明文 DNS；以及系统内置或第三方软件写入的未受限 `Allow` 规则架空防火墙默认拦截。

| 核心维度 | 传统 TUN 裸奔代理 | AI-Net-Guard 护航方案 | 底层机制 |
| :--- | :--- | :--- | :--- |
| **代理崩溃 / TUN 断开** | 降级物理网卡直连，真实 IP 与海外 API 暴露 | **静态内核规则持续生效**，仅保留国内与局域网直通 | Windows 内核 WFP ALE 丢弃一切非白名单物理出站，无需等待用户态进程响应 |
| **DNS 泄漏与抢答** | 物理网卡与 TUN 并发广播明文 DNS | **锁定静态 DNS (`223.5.5.5`) + 关闭 SMHNR / 浏览器内置 DoH** | 禁用并行 DNS、LLMNR/mDNS/NetBIOS，TUN 内加密 DoH |
| **IPv6 与 WebRTC** | 运营商 IPv6 / STUN 绕过 TUN 暴露真实 IP | **物理 IPv6 切断 + 进程/路由双层 STUN 封锁** | 解绑物理 `ms_tcpip6`，封锁 12 端口 STUN/TURN + Chromium 策略 |
| **后台资源开销** | 常驻 Guard 守护进程占用 50–150 MB 内存 | **无常驻后台进程（空闲 0 进程 / 0 MB 待机内存）** | Windows Event Log 原生事件唤醒，跑完即退 |
| **双核心架构延迟** | TUN 前端与后端产生内部回环二跳中继 | **端到端物理直出**，消除二跳开销 | 物理网卡动态注入高优先级 `/32` 主机明细路由（LPM） |
| **防冒名规则穿透** | 第三方软件添加 `interfacetype=any` 放行规则绕过防御 | **结构体白名单强校验**，无约束规则自动隔离 | 注册表单遍审计，隔离未受限的伪装 Allow 规则 |

---

## 内核级静态防泄漏数据流

无论 TUN 处于在线加密状态，还是代理核心崩溃离线，静态内核规则均持续生效，无需任何后台常驻进程介入：

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/datapath-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/datapath-zh-light.svg" />
    <img src="docs/assets/datapath-zh-light.svg" alt="AI-Net-Guard 内核 WFP 静态防线与数据流" width="100%" />
  </picture>
</p>

<sub>自动适配 GitHub 深色 / 浅色模式。</sub>

### 无常驻事件引擎与多内核兼容

| 架构模块 | 工作机制与覆盖范围 |
| :--- | :--- |
| **事件驱动自愈引擎**<br />`AI-Guard-Mode-Event` | 订阅 `NetworkProfile 10000/10001`（网络切换）、`Power-Troubleshooter 1` / `Kernel-Power 107/507`（S3/S0ix 唤醒）、`BootTrigger` 及 60 分钟兜底。任务在 Session 0 按需检查 DNS、节点规则、无约束 Allow 规则、活跃 TUN 和失效代理，完成后退出。 |
| **Xray 原生 TUN** | 绑定 `AI-Guard-Allow-TUN-Alt`（`xray_tun`）与 `AI-Guard-Allow-Node-*`；附带 Win11 24H2 Wintun `Error 5: Access is denied` IPv6 修复补丁（[`patches/xray-win11-24h2-tun.patch`](patches/xray-win11-24h2-tun.patch)）。 |
| **sing-box 原生 TUN** | 绑定 `AI-Guard-Allow-TUN`（`singbox_tun`）与静态节点放行规则，原生支持 L3 捕获与 53 端口劫持，兼容 Hysteria2 端口跳跃范围。 |
| **v2rayN 双核心（推荐）** | `singbox_tun` 前端捕获 + `xray.exe` 后端出站；通过物理网卡 `/32` LPM 主机路由让 Xray 物理直出远端节点，消除内部二跳回环延迟。 |
| **Mihomo / Clash TUN** | 动态识别 `mihomo_tun` / `Meta` 适配器别名并自动绑定放行规则。 |

历史实测参考：v5.9.10 在一次 Windows 11 实测中，事件任务稳态检查耗时 2.398 秒，重复事件去抖路径耗时 1.277 秒（单次样本，实际耗时随设备和需修复项变化，详见 [v5.9.10 验证结果](docs/releases/v5.9.10.md#验证结果)）。

---

## 快速上手

### 一键复制给 AI 辅助部署（安全优先）

涉及系统防火墙（WFP）、DNS 与 IPv6 修改，建议复制以下带安全边界的提示词给 **Claude Code / Codex CLI / Antigravity / Cursor / Qoder CLI**，先只读体检再由你确认执行：

```text
请帮我在 Windows 本机安全评估并辅助部署 YOIMIYA66/AI-Net-Guard：

1. 先执行只读检查（不修改任何系统设置）：确认 Windows 版本、是否已有 `v2rayN` / `Xray` / `sing-box` / `Mihomo` 且开启 TUN 模式，并说明本项目的 17 项策略（默认开启 16 项：15 项防护与自愈 + 1 项自动系统代理偏好）、45 分钟自动回滚定时器（GUI 与 CLI 统一默认 45 分钟，回读校验实际到期时间）以及三级离线恢复工具 `Emergency-Rescue.bat`。
2. 优先引导我从 GitHub Releases 下载单文件 `AI-Net-Guard.exe`（或包含全部脚本与 EXE 的 `AI-Net-Guard-portable.zip`）与 `Emergency-Rescue.bat` 通过 GUI 部署；如我明确选择命令行部署，则克隆 `https://github.com/YOIMIYA66/AI-Net-Guard.git` 并先运行只读审计 `.\scripts\00-audit.ps1` 与 `.\scripts\04-wfp-audit.ps1`，把审计结果汇报给我。
3. 严格安全边界：在获得我明确确认且已准备好 `Emergency-Rescue.bat` 前，绝不擅自修改 Windows 防火墙 WFP 规则、DNS、IPv6 绑定或目录 ACL。
4. 仅在我逐步确认后，才协助执行部署脚本并在完成后运行免提权只读检查 `.\scripts\07-mode.ps1 -Status` 验证健康状态。
```

### 方式 A：原生 GUI 桌面配置中心（推荐）

无需安装额外运行时，单文件双击即用：

1. 前往 [Releases](https://github.com/YOIMIYA66/AI-Net-Guard/releases/latest) 下载 `AI-Net-Guard.exe`（或下载完整便携包 `AI-Net-Guard-portable.zip`）与 `Emergency-Rescue.bat`。
2. 双击运行 `AI-Net-Guard.exe`（触发一次 UAC 管理员授权），自动探测 `v2rayN` 路径、活跃代理核心、TUN 虚拟网卡与基线完整性状态。
3. 使用默认的 **推荐日常防御预设**（开启 16 项默认配置：15 项防护与自愈 + 1 项 `AutoSystemProxy` 代理偏好，严格全局 NRPT DoH 关闭），点击 **「首次一键部署防护 / 应用配置更改」**。首次部署会挂载 45 分钟自动回滚安全网（并回读校验到期时间），等待基线校验、部署至 `C:\AI-Net-Guard`、ACL 锁定与事件任务注册验证通过后自动固化。
4. GUI 内置 **中英双语即时切换**、**当前用户系统代理开关（写入回读校验与部分失败提示）**、**立即同步节点 / 刷新候选节点**、**极速体检（区分通过 / 硬失败 / 未确认 / 连通性异常）**、**全量回归体检**、**快速恢复联网（保留入站策略与原始备份）** 与 **一键完整卸载（按网卡 GUID 还原并列出待确认外部项）**。

> [!TIP]
> **三级离线应急恢复工具**：[`Emergency-Rescue.bat`](Emergency-Rescue.bat) 随 `AI-Net-Guard.exe` 解压至 `C:\AI-Net-Guard\Emergency-Rescue.bat`（也可单独离线下载运行）。它调用 Windows 系统内置工具（PowerShell / `netsh` / `schtasks` / `reg`），自动请求管理员权限并提供三级恢复模式：
> 1. **快速恢复联网（默认）**：仅撤销 AI-Net-Guard 造成的出站阻断、AI-Guard 规则/NRPT 与代理变更，按基线还原 DNS/IPv6，**保留用户原有防火墙入站策略与全部原始备份/元数据**，不执行 Winsock 重置；
> 2. **完整卸载**：调用 `09-rollback.ps1` 按原始基线完整还原；
> 3. **系统网络重置**：显式列出影响范围并要求输入 `RESET` 确认，才执行全局 DHCP/IPv6/Winsock 重置（仍不强制开放入站）。
>
> 每一步均检查真实执行结果，结束时分别报告 **本地恢复**、**本地 DNS** 与 **外部连通性**（退出码：`0` 完全恢复 / `10` 本地已恢复但外网未确认 / `2` 部分恢复 / `1` 恢复失败）。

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

# 3. DNS / IPv6 / SMHNR 加固（生成带 BatchId 与 SHA-256 的 backup\baseline.json）
.\scripts\01-dns-hardening.ps1

# 4. 部署内核防火墙静态规则，并挂载 45 分钟自动回滚定时器（注册后强制回读校验）
.\scripts\02-killswitch.ps1 -RollbackMinutes 45

# 5. 验证出站通道并正式固化（先安装并回读事件任务，再取消回滚定时器；链式代理可传 -ExpectedEgressIps）
.\scripts\03-verify.ps1 -WfpCheck
.\scripts\08-commit.ps1

# 6. 锁定 C:\AI-Net-Guard 目录 ACL 权限
.\scripts\13-harden-acl.ps1
```

</details>

---

## 17 项可配置策略

所有 17 项策略统一定义于唯一数据源 [`scripts/policy-schema.json`](scripts/policy-schema.json)（含 **16 项防泄漏/自愈策略 + 1 项 `AutoSystemProxy` 代理偏好**；默认开启 **16 项**，`StrictNrptDoh` 默认关闭），可在 GUI 中可视化勾选或通过 `backup\guard-policy.json` 与 [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) 幂等编排。

<details>
<summary><strong>展开查看全部 17 项策略键值、默认状态与关闭行为</strong></summary>

| 策略分类 | 策略键值 | 功能名称 | 默认 | 安全与业务释义 | 关闭时行为 |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **1. 流量与防火墙** | `AllowCnDirect` | 中国大陆 IPv4 直连白名单 | **ON** | 6,516 条聚合大陆 IPv4 直连；关代理时国内不断网 | 严格全局熔断（TUN 断开时国内亦切断） |
| **1. 流量与防火墙** | `AllowLan` | 局域网设备互访 | **ON** | 允许访问同局域网 NAS、打印机、投屏与路由器 | 禁用 `AI-Guard-Allow-LAN` |
| **1. 流量与防火墙** | `AllowNcsi` | Windows 联网图标探针 | **ON** | 放行 `13.107.4.52:80`，避免任务栏误报无网络 | 禁用 `AI-Guard-Allow-NCSI` |
| **1. 流量与防火墙** | `QuarantineRogueAllow` | 第三方无约束放行规则隔离 | **ON** | 自动检测并隔离未受限 Allow 规则（含防前缀冒名） | 停止自动隔离并恢复被隔离规则 |
| **2. DNS 防护** | `LockPhysicalDns` | 物理网卡静态 DNS (`223.5.5.5`) + 禁浏览器内置 DoH | **ON** | 防止运营商 DHCP DNS 劫持并禁用 Chrome/Edge 内置 DoH 与预取 | 按网卡 GUID 还原备份中的原始 DHCP/自定义 DNS 与浏览器策略 |
| **2. DNS 防护** | `DisableSmhnr` | 禁用并行多宿主 DNS (`SMHNR`) | **ON** | 阻止物理与虚拟网卡并发抢答 DNS | 恢复 Windows 默认并行解析 |
| **2. DNS 防护** | `DisableLlmnrNetbios` | 禁用 LLMNR / mDNS / NetBIOS | **ON** | 防止域名查询多播/广播至局域网并免疫局域网欺骗 | 恢复默认多播与 NetBIOS 设置 |
| **2. DNS 防护** | `StrictNrptDoh` | 严格全局 NRPT DoH | **OFF** | 强制全系统走 `1.1.1.1` DoH 且禁 UDP 回退（关代理后国内无法解析） | 移除 `AI-Guard*` NRPT 策略 |
| **2. DNS 防护** | `BlockWebRtcLeak` | WebRTC STUN/TURN 双重盾 | **ON** | 物理网卡封锁 12 端口 STUN/TURN（3478/3479/5349/5350/19302-19309）并写入 Chrome/Edge 策略 | 禁用拦截规则并恢复浏览器策略 |
| **3. IPv6 双栈** | `DisablePhysicalIpv6` | 禁用物理网卡 IPv6 绑定 | **ON** | 防止应用经运营商原生 IPv6 绕过 IPv4 TUN 直连海外 | 按网卡 GUID 恢复物理网卡 `ms_tcpip6` 绑定 |
| **3. IPv6 双栈** | `PreferIpv4Prefix` | 提升 IPv4 寻址优先级 | **ON** | 消除 Python / Git / CLI 等待 IPv6 AAAA 超时的卡顿 | 恢复原始 `DisabledComponents` 与前缀表 |
| **4. 自愈基座** | `ZeroResidentMonitor` | 无常驻事件触发自愈 | **ON** | 无常驻后台进程；网络切换/开机/唤醒按事件检查并退出 | 注销计划任务，仅保留静态防火墙 |
| **4. 自愈基座** | `AutoNodeSync` | 多内核节点与端口热同步 | **ON** | `v2rayN` 切节点、端口跳跃或换核时自动放行新节点 | 冻结当前节点规则，停止跟踪配置 |
| **4. 自愈基座（代理偏好）** | `AutoSystemProxy` | 默认自动配置 Windows 系统代理 | **ON** | 仅按当前用户范围配置 WinINET 至 v2rayN 活跃端口并同步 `SysProxyType=1`（兼容家宽/链式节点） | 关闭当前用户系统代理并同步 `SysProxyType=0`（纯 TUN 模式） |
| **4. 自愈基座** | `AutoHealStaleProxy` | 残留死系统代理自动清理 | **ON** | 代理崩溃后自动清理失效 `127.0.0.1` 代理 | 不自动清理失效本地回环代理 |
| **4. 自愈基座** | `DomesticNtp` | 国内高可用 NTP 校时 | **ON** | 配置阿里/腾讯/国家授时中心，防止时钟偏差致 VLESS 失败 | 恢复原始 Windows 时间服务器 |
| **4. 自愈基座** | `HardenInstallAcl` | 安装目录 ACL 防篡改 | **ON** | 锁定 `C:\AI-Net-Guard` 为管理员只写，防非提权篡改 | 在移除全部 SYSTEM 任务后恢复继承权限 |

</details>

---

## 发行文件与支持环境

### Release 发行文件用途说明

| 发行附件 | 用途说明 |
| :--- | :--- |
| `AI-Net-Guard.exe` | 单文件原生 Windows WPF 配置中心（`.NET Framework 4.8`，内置全部脚本与数据，双击运行） |
| `AI-Net-Guard.exe.sha256` | `AI-Net-Guard.exe` 的 SHA-256 校验文件，用于下载完整性核验 |
| `Emergency-Rescue.bat` | 独立可离线运行的三级应急网络恢复入口（快速恢复联网 / 完整卸载 / 系统网络重置） |
| `AI-Net-Guard-portable.zip` | 完整便携压缩包，打包了 `AI-Net-Guard.exe`、`.sha256`、`Emergency-Rescue.bat`、全部 `scripts/` 与文档 |

### 支持环境矩阵

| 维度 | 支持范围与验证状态 |
| :--- | :--- |
| **操作系统** | Windows 11（实测 24H2）与 Windows 10 x64（`StrictNrptDoh` 需要系统原生 DoH 支持，即 Windows 11 / Server 2022+） |
| **PowerShell 引擎** | Windows PowerShell 5.1 与 PowerShell 7.x 双引擎兼容（CI 与本地双引擎单测门禁覆盖） |
| **代理客户端 / 内核** | `v2rayN` 6.x/7.x、`Xray-core`、`sing-box`、`Mihomo` |
| **权限要求** | 只读审计与 `-Status` 支持普通用户终端；部署、修改策略、卸载与应急恢复需管理员权限（UAC） |

---

## 日常维护与常用命令

部署完成后日常无需人工干预；如需命令行检查或维护：

```powershell
# 普通用户 / IDE 终端只读检查（免 UAC）
cd C:\AI-Net-Guard
.\scripts\07-mode.ps1 -Status                # 查看防御状态、基线完整性、中断操作提示、待恢复网卡与 ACL
.\scripts\10-sync-node-rule.ps1 -WhatIfOnly  # 预检 v2rayN 当前配置中的节点 IP 与端口

# 管理员终端运维命令
.\scripts\07-mode.ps1                        # 立即执行一次健康检查与自愈同步（按需修复并退出）
.\scripts\07-mode.ps1 -ReplayPendingAdapters # USB 网卡重新接入后按 GUID 补执行待恢复 DNS/IPv6 清单
.\scripts\verify-leak-test.ps1               # 端到端防泄漏与连通性验证（退出码: 0 通过 / 1 硬失败 / 2 未确认 / 3 防泄漏通过但连通性异常）
.\scripts\12-regression.ps1                  # 全量自动化回归测试套件（含 10s 实机 pktmon DNS 抓包）
.\scripts\13-harden-acl.ps1 -SyncWorkspace   # 从仓库同步最新 scripts\、policy-schema.json 与 Emergency-Rescue.bat 至生产目录并重新加固 ACL
.\scripts\09-rollback.ps1                    # 按原始基线完整卸载（按网卡 GUID 还原，保留未插拔网卡待恢复清单）
```

如需为特定工具放行出站规则，在 `C:\AI-Net-Guard\backup\allowed-outbound-rules.json` 中添加规则名白名单（如 `["My-Custom-App-Rule", "Tailscale-Outbound-Allow"]`）。

---

## 工程脚本与目录索引

| 路径 | 入库 | 职责 |
| :--- | :---: | :--- |
| `scripts/` | 是 | 唯一发行脚本源与 [`policy-schema.json`](scripts/policy-schema.json)，`gui/build.ps1` 自动打包全部文件 |
| `gui/` | 是 | 原生 C# WPF 配置中心（`.NET Framework 4.8`）与构建门禁 |
| `tests/` | 是 | 构建期与 CI 双引擎回归门禁（含 [`test-recovery-reliability.ps1`](tests/test-recovery-reliability.ps1) R01–R16、R18–R21），**不打入 `payload.zip`** |
| `docs/` | 是 | 技术复盘、[`REPO-LAYOUT.md`](docs/REPO-LAYOUT.md) 与 [`docs/releases/`](docs/releases) 发布说明 |
| `dist/` `backup/` `logs/` `scratch/` | 否 | 构建产物、运行时备份、活体日志与本地调试脚本 |

> 完整架构演进与技术复盘见 [`CURRENT-IMPLEMENTATION.md`](CURRENT-IMPLEMENTATION.md)，目录边界见 [`docs/REPO-LAYOUT.md`](docs/REPO-LAYOUT.md)。

<details>
<summary><strong>展开查看全部脚本与组件明细（00–19、共享库、脱困脚本与构建门禁）</strong></summary>

| 脚本 / 组件 | 功能说明 |
| :--- | :--- |
| [`scripts/00-audit.ps1`](scripts/00-audit.ps1) | 只读状态快照（网卡、路由、DNS、IPv6 前缀表、NTP、防火墙与代理配置） |
| [`scripts/01-dns-hardening.ps1`](scripts/01-dns-hardening.ps1) | 静态 `223.5.5.5` DNS、断物理 IPv6、IPv4 优先、关 LLMNR/mDNS/NetBIOS/SMHNR、国内 NTP，生成带 `BatchId` 与 SHA-256 的基线 |
| [`scripts/02-killswitch.ps1`](scripts/02-killswitch.ps1) | 备份 `.wfw`、部署 `AI-Guard-*` 静态规则、`DefaultOutboundAction=Block` 与 45 分钟回滚网（注册后强制回读校验） |
| [`scripts/03-verify.ps1`](scripts/03-verify.ps1) | 出站通道多维验证（`Proxy=$null` 直连探测、`-WfpCheck`、断网测试） |
| [`scripts/04-wfp-audit.ps1`](scripts/04-wfp-audit.ps1) | 导出 WFP Filter 树，审计 Xray 动态过滤器，支持 `pktmon` 抓包排查 |
| [`scripts/05-xray-direct-test.ps1`](scripts/05-xray-direct-test.ps1) | 验证 Xray `geosite:cn -> direct` 下的 `ALE_AUTH_CONNECT` 内核放行行为 |
| [`scripts/06-boot-guard.ps1`](scripts/06-boot-guard.ps1) | 跨重启安全网（`-Arm` 预置 / `-Remove` 移除） |
| [`scripts/07-mode.ps1`](scripts/07-mode.ps1) | 核心调度中枢：事件自愈、多内核节点热同步、防冒名规则隔离、免提权 `-Status`（含基线状态） |
| [`scripts/08-commit.ps1`](scripts/08-commit.ps1) | 分项校验不变量/基础联网/代理出口，先安装并回读事件任务（尊重 `ZeroResidentMonitor=false`），再注销回滚定时器 |
| [`scripts/09-rollback.ps1`](scripts/09-rollback.ps1) | 完整复原卸载：基线完整性校验、按 `InterfaceGuid` 还原 DNS/IPv6、按写入前快照恢复系统代理、输出待确认项 |
| [`scripts/10-sync-node-rule.ps1`](scripts/10-sync-node-rule.ps1) | 手动或 `-WhatIfOnly` 预检多内核节点与端口防火墙规则同步 |
| [`scripts/11-geo-cn.ps1`](scripts/11-geo-cn.ps1) | 流式解析 `geoip.dat` 并聚合生成 6,516 行的 [`cn-ipv4.txt`](cn-ipv4.txt) |
| [`scripts/12-regression.ps1`](scripts/12-regression.ps1) | 全量自动化回归套件（静态规则、ACL、无常驻特征、TUN 熔断、10 秒 `pktmon` 抓包） |
| [`scripts/13-harden-acl.ps1`](scripts/13-harden-acl.ps1) | 生产目录 ACL 防篡改锁定（支持 `-Undo` 与 `-SyncWorkspace`） |
| [`scripts/14-apply-policy.ps1`](scripts/14-apply-policy.ps1) | 声明式策略编排器：基于 `policy-schema.json` 幂等应用全部 17 项策略，记录操作前快照与步骤审计日志 |
| [`scripts/15-webrtc-browser-shield.ps1`](scripts/15-webrtc-browser-shield.ps1) | 浏览器进程级（Chrome/Edge）物理 UDP 封锁 + 代理核心 STUN/TURN 端口封锁（`-Apply/-Verify/-Remove/-DryRun`） |
| [`scripts/16-browser-residue.ps1`](scripts/16-browser-residue.ps1) | 清理已卸载浏览器（DCBrowser / Firefox）注册表与孤儿目录残留（JSON 备份 + `-Restore`） |
| [`scripts/17-autorepair-task.ps1`](scripts/17-autorepair-task.ps1) | 自愈计划任务管理器（`-Status` / `-Install` / `-Install -SelfTest` / `-Remove`） |
| [`scripts/18-route-stun-guard.ps1`](scripts/18-route-stun-guard.ps1) | 路由层 STUN/TURN 封锁（`3478,3479,5349,5350,19302-19309 -> block`），带 `guiNDB.db` 备份、SHA-256 与 WAL 安全拒写 |
| [`scripts/19-emergency-rescue.ps1`](scripts/19-emergency-rescue.ps1) | 三级应急恢复执行引擎（`Quick` / `Uninstall` / `SystemReset`），保留入站策略与原始备份，分项验证本地恢复与外网连通性 |
| [`scripts/lib-guard-recovery.ps1`](scripts/lib-guard-recovery.ps1) | 统一恢复内核库：基线四态完整性、网卡 GUID 恢复与归属账本、写前代理快照与回读、增量操作日志、统一部署校验、安全提交与救援引擎 |
| [`scripts/lib-stun-guard.ps1`](scripts/lib-stun-guard.ps1) | 12 端口 STUN/TURN 唯一定义与前置规则遮蔽分析库（7 个脚本共用，缺库硬停） |
| [`scripts/policy-schema.json`](scripts/policy-schema.json) | 17 项策略与退出码契约的唯一数据源 |
| [`scripts/verify-leak-test.ps1`](scripts/verify-leak-test.ps1) | 端到端防泄漏与连通性验证（退出码 `0` 通过 / `1` 硬失败 / `2` 不可判定 / `3` 防泄漏通过但连通性异常） |
| [`Emergency-Rescue.bat`](Emergency-Rescue.bat) | 离线三级应急恢复入口脚本（调用 Windows 内置工具，支持交互菜单与非交互参数） |
| [`scripts/align-xray-egress.bat`](scripts/align-xray-egress.bat) | 注入物理网卡 `/32` 主机路由，消除双核二跳开销 |
| [`scripts/run-disable-telemetry.bat`](scripts/run-disable-telemetry.bat) | 关闭 Win11 `DiagTrack` 遥测，消除海外遥测拦截 `connectex 10013` 报错 |
| [`gui/build.ps1`](gui/build.ps1) | 构建总门禁：ASCII + AST 校验 → 全部 `tests/` 回归 → 打包 `payload.zip` → 编译 exe → 打包完整 `portable.zip` → 资产一致性校验 |

</details>

---

## 已知安全边界

1. **TUN 离线时所有境外直连默认丢弃（Fail-Closed）**：代理断开时 GitHub、Google、境外 AI API 均由内核硬丢弃；大陆直连与本地局域网不受影响。
2. **Xray 动态 WFP 过滤层**：启用 `autoSystemWfpBlockLeak` 时，Xray 为自身安装 `ALE_AUTH_CONNECT` 过滤驱动；其余进程由 Windows 防火墙严格管控，`sing-box` 则完全受 AI-Net-Guard 规则约束。
3. **WebRTC 与 STUN/TURN 覆盖边界**：12 端口 STUN/TURN 规则不覆盖非常规端口（如 `udp/443`）；Edge 登录 Microsoft 个人账户的配置文件不会应用浏览器级 WebRTC 策略，此时由防火墙层单独承担防护。
4. **国内 IP 反代节点**：部署在大陆公网 IP 的第三方中转服务会命中 `AI-Guard-Allow-CN` 走直连。
5. **机场 / 酒店强制认证门户（Captive Portals）**：若认证页位于境外 IP 或依赖私有 DNS 劫持，建议先运行 `Emergency-Rescue.bat` 选择 **模式 1（快速恢复联网）** 临时解除项目拦截（保留原入站策略与原始备份，无需重置系统网络），完成认证后再重新应用策略。

---

## 开源许可证

本项目基于 [MIT License](LICENSE) 开源。
