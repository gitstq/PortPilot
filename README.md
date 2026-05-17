# 🚀 PortPilot

**Lightweight Port Management & Security Audit Engine CLI**
**轻量级端口管理与安全审计引擎命令行工具**

[English](#english) | [简体中文](#简体中文) | [繁體中文](#繁體中文)

---

<a href="https://pypi.org/project/portpilot/"><img src="https://img.shields.io/badge/Python-3.8+-blue.svg" alt="Python"></a>
<a href="https://github.com/gitstq/PortPilot/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License"></a>
<a href="https://github.com/gitstq/PortPilot"><img src="https://img.shields.io/badge/Zero_Dependencies-✓-success.svg" alt="Zero Deps"></a>
<a href="https://github.com/gitstq/PortPilot"><img src="https://img.shields.io/badge/Cross_Platform-✓-blueviolet.svg" alt="Cross Platform"></a>

---

## 简体中文

### 🎉 项目介绍

PortPilot 是一款专为开发者和运维人员打造的**轻量级端口管理与安全审计工具**。灵感来源于网络安全管理中对端口暴露风险快速评估的需求——当你需要快速了解一台主机暴露了哪些端口、存在哪些安全风险时，PortPilot 能在几秒内给出答案。

PortPilot 通过 TCP 连接扫描检测主机开放端口，自动识别服务类型，并从 **安全知识库** 中匹配风险规则，输出 **0-100 的风险评分** 和可操作的修复建议。**零外部依赖**，纯 Python 标准库实现，一条命令即可完成扫描+审计。

#### 💡 差异化亮点

- 🚀 **零依赖** — 纯 Python 标准库实现，无需安装 nmap、masscan 等工具
- 🛡️ **内置安全知识库** — 18+ 内置安全规则，覆盖数据库、远程桌面、文件共享等高风险服务
- ⚡ **多线程并发扫描** — 默认 100 线程，毫秒级完成 Top 100 端口扫描
- 🔍 **智能服务识别** — 内置 200+ 常见端口服务名数据库
- 🚨 **危险组合检测** — 自动识别 RDP+SMB、Redis+MongoDB 等危险端口组合
- 📊 **风险评分系统** — 0-100 风险评分 + A-F 安全等级
- 📋 **多格式输出** — 终端报告、JSON 格式、紧凑单行输出，适配 CI/CD
- 🎨 **精美终端输出** — 彩色报告，直观的端口状态和安全风险展示

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **TCP 端口扫描** | 支持 Top 20/100 端口快速扫描、自定义范围扫描、指定端口扫描 |
| 🏷️ **服务识别** | 内置 200+ 常见端口服务名映射，自动识别开放端口服务类型 |
| 📡 **Banner 抓取** | 自动抓取服务 Banner 信息，辅助服务版本识别 |
| 🛡️ **安全审计** | 18+ 内置安全规则，覆盖 Telnet、SMB、RDP、Redis、MongoDB 等高风险服务 |
| 🚨 **组合风险检测** | 自动识别多端口组合带来的叠加安全风险 |
| 📊 **风险评分** | 加权风险评分算法，输出 0-100 风险分数和 A-F 安全等级 |
| ⚡ **并发扫描** | 多线程并发，可自定义线程数和超时时间 |
| 📋 **多格式输出** | 终端彩色报告、JSON 结构化输出、紧凑单行输出 |

### 🚀 快速开始

#### 环境要求

- **Python 3.8+**（无需 nmap、无需 root 权限）

#### 安装

```bash
# 从 PyPI 安装（推荐）
pip install portpilot

# 或从源码安装
git clone https://github.com/gitstq/PortPilot.git
cd PortPilot
pip install -e .
```

#### 使用

```bash
# 快速扫描 Top 20 端口
portpilot scan localhost

# 扫描 Top 100 端口
portpilot scan localhost --top 100

# 扫描指定端口范围
portpilot scan localhost --range 1-1024

# 扫描指定端口
portpilot scan localhost --ports 22,80,443,3306,6379

# 扫描 + 安全审计
portpilot scan localhost --top 100 --audit

# 仅运行安全审计（扫描+审计）
portpilot audit localhost

# JSON 格式输出（适合 CI/CD）
portpilot scan localhost --json

# 紧凑单行输出
portpilot scan localhost --compact

# 自定义超时和线程数
portpilot scan localhost --timeout 2.0 --threads 200

# 显示关闭的端口
portpilot scan localhost --show-closed
```

### 📖 详细使用指南

#### 扫描模式

| 模式 | 命令 | 说明 |
|------|------|------|
| 快速扫描 | `--top 20` | 扫描最常见 20 个端口（~1秒） |
| 标准扫描 | `--top 100` | 扫描最常见 100 个端口（~3秒） |
| 范围扫描 | `--range 1-1024` | 扫描指定端口范围 |
| 自定义扫描 | `--ports 22,80,443` | 扫描指定的端口列表 |

#### 安全审计规则

PortPilot 内置以下安全审计规则：

| 服务 | 端口 | 风险级别 | 说明 |
|------|------|---------|------|
| Telnet | 23 | 🟠 高 | 明文传输，存在严重安全风险 |
| SMB | 445 | 🟠 高 | 勒索病毒常用攻击入口 |
| RDP | 3389 | 🟠 高 | 暴力破解和勒索软件目标 |
| Redis | 6379 | 🔴 严重 | 默认无认证，可导致 RCE |
| MongoDB | 27017 | 🔴 严重 | 默认无认证，数据泄露风险 |
| Elasticsearch | 9200 | 🔴 严重 | 默认无认证，数据泄露风险 |
| Memcached | 11211 | 🟠 高 | 可被用于 DDoS 放大攻击 |
| MySQL | 3306 | 🟠 高 | 数据库直接暴露 |
| PostgreSQL | 5432 | 🟠 高 | 数据库直接暴露 |
| MSSQL | 1433 | 🟠 高 | 数据库直接暴露 |
| FTP | 21 | 🟡 中 | 明文传输凭证 |
| DNS | 53 | 🟡 中 | DNS 放大攻击风险 |
| VNC | 5900 | 🟠 高 | 弱加密或无加密 |

#### CI/CD 集成

```yaml
# GitHub Actions 示例
- name: Port Security Audit
  run: |
    pip install portpilot
    portpilot scan ${{ secrets.HOST }} --top 100 --audit --json > audit-report.json
    # 根据风险评分决定是否失败
```

#### 输出示例

```
╔══════════════════════════════════════════════════════════╗
║          🚀 PortPilot - Port Scan Report             ║
╚══════════════════════════════════════════════════════════╝

  🎯 Target: 192.168.1.100 (192.168.1.100)
  📡 Scan Type: top-ports
  🔢 Ports Scanned: 100
  ⏱️  Duration: 2.3s

  📊 Summary
     🟢 Open:     5

  🔓 Open Ports
  ───────────────────────────────────────────────────────
    PORT     STATE  SERVICE               RISK        TIME
  ───────────────────────────────────────────────────────
    22  open  ssh                   info  0.5ms
    80  open  http                  info  1.2ms
   443  open  https                 info  0.8ms
  3306  open  mysql               medium  1.5ms
  8080  open  http-proxy            low  2.1ms
```

### 💡 设计思路与迭代规划

#### 设计理念

PortPilot 的核心理念是 **"零门槛端口安全体检"**。传统的端口扫描工具（如 nmap）功能强大但安装配置复杂，且需要 root 权限。PortPilot 专注于：

1. **零安装门槛** — pip install 即可，纯 Python 无需编译
2. **无需 root** — 使用 TCP Connect 扫描，普通用户权限即可运行
3. **安全导向** — 不仅告诉你哪些端口开放，更告诉你存在什么安全风险
4. **快速反馈** — Top 20 端口 1 秒内完成，适合日常快速检查

#### 后续规划

- [ ] 📊 历史扫描结果对比与趋势分析
- [ ] 🔔 告警阈值配置（风险评分超过阈值自动告警）
- [ ] 🌐 Web Dashboard 可视化
- [ ] 📄 HTML/PDF 报告导出
- [ ] 🔗 SSH 隧道扫描支持
- [ ] 🧪 更多安全规则（容器端口、云服务端口等）

### 🤝 贡献指南

欢迎贡献！请遵循以下步骤：

1. Fork 本仓库
2. 创建功能分支：`git checkout -b feat/my-feature`
3. 提交更改：`git commit -m 'feat: add my feature'`
4. 推送分支：`git push origin feat/my-feature`
5. 提交 Pull Request

提交规范遵循 Angular Convention：
- `feat:` 新增功能
- `fix:` 修复问题
- `docs:` 文档更新
- `refactor:` 代码重构
- `test:` 测试相关
- `chore:` 构建/工具相关

### 📄 开源协议

[MIT License](LICENSE) © 2026 PortPilot Team

---

## 繁體中文

### 🎉 專案介紹

PortPilot 是一款專為開發者和運維人員打造的**輕量級埠管理與安全審計工具**。靈感來源於網路安全管理中對埠暴露風險快速評估的需求——當你需要快速了解一台主機暴露了哪些埠、存在哪些安全風險時，PortPilot 能在幾秒內給出答案。

PortPilot 透過 TCP 連線掃描偵測主機開放埠，自動識別服務類型，並從 **安全知識庫** 中匹配風險規則，輸出 **0-100 的風險評分** 和可操作的修復建議。**零外部依賴**，純 Python 標準庫實現，一條命令即可完成掃描+審計。

#### 💡 差異化亮點

- 🚀 **零依賴** — 純 Python 標準庫實現，無需安裝 nmap、masscan 等工具
- 🛡️ **內建安全知識庫** — 18+ 內建安全規則，涵蓋資料庫、遠端桌面、檔案共享等高風險服務
- ⚡ **多執行緒並發掃描** — 預設 100 執行緒，毫秒級完成 Top 100 埠掃描
- 🔍 **智慧服務識別** — 內建 200+ 常見埠服務名資料庫
- 🚨 **危險組合偵測** — 自動識別 RDP+SMB、Redis+MongoDB 等危險埠組合
- 📊 **風險評分系統** — 0-100 風險評分 + A-F 安全等級
- 📋 **多格式輸出** — 終端報告、JSON 格式、緊湊單行輸出，適配 CI/CD
- 🎨 **精美終端輸出** — 彩色報告，直觀的埠狀態和安全風險展示

### ✨ 核心特性

| 特性 | 描述 |
|------|------|
| 🔍 **TCP 埠掃描** | 支援 Top 20/100 埠快速掃描、自訂範圍掃描、指定埠掃描 |
| 🏷️ **服務識別** | 內建 200+ 常見埠服務名映射，自動識別開放埠服務類型 |
| 📡 **Banner 抓取** | 自動抓取服務 Banner 資訊，輔助服務版本識別 |
| 🛡️ **安全審計** | 18+ 內建安全規則，涵蓋 Telnet、SMB、RDP、Redis、MongoDB 等高風險服務 |
| 🚨 **組合風險偵測** | 自動識別多埠組合帶來的疊加安全風險 |
| 📊 **風險評分** | 加權風險評分演算法，輸出 0-100 風險分數和 A-F 安全等級 |
| ⚡ **並發掃描** | 多執行緒並發，可自訂執行緒數和逾時時間 |
| 📋 **多格式輸出** | 終端彩色報告、JSON 結構化輸出、緊湊單行輸出 |

### 🚀 快速開始

#### 環境需求

- **Python 3.8+**（無需 nmap、無需 root 權限）

#### 安裝

```bash
# 從 PyPI 安裝（推薦）
pip install portpilot

# 或從原始碼安裝
git clone https://github.com/gitstq/PortPilot.git
cd PortPilot
pip install -e .
```

#### 使用

```bash
# 快速掃描 Top 20 埠
portpilot scan localhost

# 掃描 Top 100 埠
portpilot scan localhost --top 100

# 掃描指定埠範圍
portpilot scan localhost --range 1-1024

# 掃描指定埠
portpilot scan localhost --ports 22,80,443,3306,6379

# 掃描 + 安全審計
portpilot scan localhost --top 100 --audit

# JSON 格式輸出（適合 CI/CD）
portpilot scan localhost --json

# 緊湊單行輸出
portpilot scan localhost --compact
```

### 📖 詳細使用指南

#### 掃描模式

| 模式 | 命令 | 說明 |
|------|------|------|
| 快速掃描 | `--top 20` | 掃描最常見 20 個埠（~1秒） |
| 標準掃描 | `--top 100` | 掃描最常見 100 個埠（~3秒） |
| 範圍掃描 | `--range 1-1024` | 掃描指定埠範圍 |
| 自訂掃描 | `--ports 22,80,443` | 掃描指定的埠列表 |

#### 安全審計規則

| 服務 | 埠 | 風險級別 | 說明 |
|------|------|---------|------|
| Telnet | 23 | 🟠 高 | 明文傳輸，存在嚴重安全風險 |
| SMB | 445 | 🟠 高 | 勒索病毒常用攻擊入口 |
| RDP | 3389 | 🟠 高 | 暴力破解和勒索軟體目標 |
| Redis | 6379 | 🔴 嚴重 | 預設無認證，可導致 RCE |
| MongoDB | 27017 | 🔴 嚴重 | 預設無認證，資料洩露風險 |
| Elasticsearch | 9200 | 🔴 嚴重 | 預設無認證，資料洩露風險 |
| Memcached | 11211 | 🟠 高 | 可被用於 DDoS 放大攻擊 |
| MySQL | 3306 | 🟠 高 | 資料庫直接暴露 |
| PostgreSQL | 5432 | 🟠 高 | 資料庫直接暴露 |
| VNC | 5900 | 🟠 高 | 弱加密或無加密 |

### 💡 設計思路與迭代規劃

#### 設計理念

PortPilot 的核心理念是 **「零門檻埠安全體檢」**。傳統的埠掃描工具（如 nmap）功能強大但安裝配置複雜，且需要 root 權限。PortPilot 專注於：

1. **零安裝門檻** — pip install 即可，純 Python 無需編譯
2. **無需 root** — 使用 TCP Connect 掃描，普通使用者權限即可執行
3. **安全導向** — 不僅告訴你哪些埠開放，更告訴你存在什麼安全風險
4. **快速回饋** — Top 20 埠 1 秒內完成，適合日常快速檢查

#### 後續規劃

- [ ] 📊 歷史掃描結果對比與趨勢分析
- [ ] 🔔 告警閾值配置
- [ ] 🌐 Web Dashboard 視覺化
- [ ] 📄 HTML/PDF 報告匯出
- [ ] 🔗 SSH 隧道掃描支援
- [ ] 🧪 更多安全規則（容器埠、雲服務埠等）

### 🤝 貢獻指南

歡迎貢獻！請遵循以下步驟：

1. Fork 本儲存庫
2. 建立功能分支：`git checkout -b feat/my-feature`
3. 提交變更：`git commit -m 'feat: add my feature'`
4. 推送分支：`git push origin feat/my-feature`
5. 提交 Pull Request

### 📄 開源協議

[MIT License](LICENSE) © 2026 PortPilot Team

---

## English

### 🎉 Introduction

PortPilot is a **lightweight port management and security audit tool** built for developers and DevOps engineers. Inspired by the need for rapid port exposure risk assessment — when you need to quickly understand which ports a host has exposed and what security risks exist, PortPilot gives you the answer in seconds.

PortPilot uses TCP connect scanning to detect open ports, automatically identifies service types, and matches against a **security knowledge base** to output a **0-100 risk score** with actionable remediation suggestions. **Zero external dependencies**, pure Python standard library, one command for scan + audit.

#### 💡 Key Differentiators

- 🚀 **Zero Dependencies** — Pure Python standard library, no nmap or masscan needed
- 🛡️ **Built-in Security Knowledge Base** — 18+ security rules covering databases, remote desktop, file sharing, and more
- ⚡ **Multi-threaded Scanning** — 100 threads by default, millisecond-level Top 100 port scan
- 🔍 **Smart Service Detection** — 200+ well-known port service name database
- 🚨 **Dangerous Combination Detection** — Auto-detects risky port combinations like RDP+SMB, Redis+MongoDB
- 📊 **Risk Scoring System** — Weighted risk scoring with 0-100 score and A-F security grade
- 📋 **Multiple Output Formats** — Terminal report, JSON, compact single-line output for CI/CD
- 🎨 **Beautiful Terminal Output** — Color-coded reports with intuitive port status and risk display

### ✨ Core Features

| Feature | Description |
|---------|-------------|
| 🔍 **TCP Port Scanning** | Top 20/100 quick scan, custom range scan, specific port scan |
| 🏷️ **Service Detection** | 200+ well-known port service mapping |
| 📡 **Banner Grabbing** | Auto-grab service banners for version identification |
| 🛡️ **Security Audit** | 18+ built-in rules for Telnet, SMB, RDP, Redis, MongoDB, etc. |
| 🚨 **Combination Risk Detection** | Auto-detects compounded risks from multiple open ports |
| 📊 **Risk Scoring** | Weighted algorithm with 0-100 score and A-F grade |
| ⚡ **Concurrent Scanning** | Multi-threaded with configurable thread count and timeout |
| 📋 **Multiple Output Formats** | Colorized terminal, JSON, compact single-line |

### 🚀 Quick Start

#### Requirements

- **Python 3.8+** (No nmap, no root required)

#### Installation

```bash
# Install from PyPI (recommended)
pip install portpilot

# Or install from source
git clone https://github.com/gitstq/PortPilot.git
cd PortPilot
pip install -e .
```

#### Usage

```bash
# Quick scan - Top 20 ports
portpilot scan localhost

# Standard scan - Top 100 ports
portpilot scan localhost --top 100

# Range scan
portpilot scan localhost --range 1-1024

# Specific ports
portpilot scan localhost --ports 22,80,443,3306,6379

# Scan + Security audit
portpilot scan localhost --top 100 --audit

# Security audit only
portpilot audit localhost

# JSON output (for CI/CD)
portpilot scan localhost --json

# Compact single-line output
portpilot scan localhost --compact

# Custom timeout and threads
portpilot scan localhost --timeout 2.0 --threads 200
```

### 📖 Detailed Guide

#### Scan Modes

| Mode | Command | Description |
|------|---------|-------------|
| Quick Scan | `--top 20` | Top 20 most common ports (~1 sec) |
| Standard Scan | `--top 100` | Top 100 most common ports (~3 sec) |
| Range Scan | `--range 1-1024` | Scan specified port range |
| Custom Scan | `--ports 22,80,443` | Scan specific port list |

#### Security Audit Rules

| Service | Port | Risk Level | Description |
|---------|------|------------|-------------|
| Telnet | 23 | 🟠 High | Plaintext transmission, severe security risk |
| SMB | 445 | 🟠 High | Common ransomware attack vector |
| RDP | 3389 | 🟠 High | Brute-force and ransomware target |
| Redis | 6379 | 🔴 Critical | No auth by default, can lead to RCE |
| MongoDB | 27017 | 🔴 Critical | No auth by default, data breach risk |
| Elasticsearch | 9200 | 🔴 Critical | No auth by default, data breach risk |
| Memcached | 11211 | 🟠 High | Can be abused for DDoS amplification |
| MySQL | 3306 | 🟠 High | Database directly exposed |
| PostgreSQL | 5432 | 🟠 High | Database directly exposed |
| VNC | 5900 | 🟠 High | Weak or no encryption |

#### CI/CD Integration

```yaml
# GitHub Actions example
- name: Port Security Audit
  run: |
    pip install portpilot
    portpilot scan ${{ secrets.HOST }} --top 100 --audit --json > audit-report.json
```

### 💡 Design Philosophy & Roadmap

#### Design Philosophy

PortPilot's core philosophy is **"Zero-Barrier Port Security Check"**. Traditional port scanners (like nmap) are powerful but complex to install and require root privileges. PortPilot focuses on:

1. **Zero Install Barrier** — pip install and go, pure Python no compilation
2. **No Root Required** — TCP Connect scan works with regular user privileges
3. **Security-Oriented** — Not just which ports are open, but what risks they pose
4. **Instant Feedback** — Top 20 ports in under 1 second for quick daily checks

#### Roadmap

- [ ] 📊 Historical scan comparison and trend analysis
- [ ] 🔔 Alert threshold configuration
- [ ] 🌐 Web Dashboard visualization
- [ ] 📄 HTML/PDF report export
- [ ] 🔗 SSH tunnel scanning support
- [ ] 🧪 More security rules (container ports, cloud service ports, etc.)

### 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork this repository
2. Create a feature branch: `git checkout -b feat/my-feature`
3. Commit your changes: `git commit -m 'feat: add my feature'`
4. Push the branch: `git push origin feat/my-feature`
5. Submit a Pull Request

### 📄 License

[MIT License](LICENSE) © 2026 PortPilot Team
