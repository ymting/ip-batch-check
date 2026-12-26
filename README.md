# Windows 批量节点 / Clash 订阅 IP 质量检测与测速工具

在 Windows 上一键批量检测 Clash 订阅或节点链接的 **IP 质量、流媒体/AI 解锁与下行速度**，自动生成带排行榜和筛选功能的 `.html` / `.csv` 报告。不改系统代理，无需 WSL / Docker。

---

## 快速开始

### 1. 获取工具与准备环境（只需一次）
- **最省事（推荐）**：直接到本仓库 **Releases** 下载 `ip-batch-check-v*.zip`（**已内置 `bin/mihomo.exe`，解压即用**）。
- **源码克隆 / 缺少内核**：双击 `run.bat` 时会**自动检查环境**（`Python` / `PyYAML` / `curl.exe` / `results/` / `bin/mihomo.exe`），若缺少 `PyYAML` 会尝试自动安装，若缺少或损坏 `bin/mihomo.exe` 会自动从 [MetaCubeX/mihomo 官方 Releases](https://github.com/MetaCubeX/mihomo/releases) 匹配架构下载解压；下载失败时会提示输入代理重试或给出手动放置指引。
- **运行环境**：Windows 10 / 11（自带 `curl.exe`）+ **Python 3.10+**（安装时勾选 `Add python.exe to PATH`）。

### 2. 双击 `run.bat`（最省事）
按提示选模式（推荐 **`[2]` 完整检测：IP 质量 + 节点测速**），再输入订阅 URL、拖入本地 `.yaml` 文件，或直接粘贴节点链接 / Clash 节点片段即可。

### 3. 命令行用法
```powershell
# 预览订阅节点（默认自动过滤剩余流量/到期/官网等占位节点）
python ip_batch_check.py "https://你的订阅URL" --list

# 完整检测：IP 质量 + 下行测速（默认 20MB / 超时 10s / 测速并发 2 / 质量并发 20）
python ip_batch_check.py "sub.yaml" --speed

# 仅测速模式（跳过 IP 属性/风险库/解锁）
python ip_batch_check.py "sub.yaml" --speed-only

# 筛选关键词 + 双栈检测 IPv4/IPv6 + 测单节点极限峰值（测速并发 1）
python ip_batch_check.py "sub.yaml" --include "香港|SG|日本" --exclude "倍率|x2" --dual --speed --speed-concurrency 1

# 从终端粘贴节点链接或裸 Clash YAML 片段（按 Ctrl+Z 并回车结束）
python ip_batch_check.py --stdin --speed

# 国内直连拉取订阅失败时，临时指定拉取代理
python ip_batch_check.py "https://你的订阅URL" --sub-proxy http://127.0.0.1:7890 --speed
```

报告默认输出到脚本目录下的 **`results/`** 文件夹（仅 `.html` 和 `.csv`；失败超半数时额外导出 `.mihomo.log`）。

---

## 报告预览

> 以下为使用保留测试 IP 生成的**脱敏演示报告**截图。

### 紧凑总览与五大榜单（默认视图，一屏看完无横向滚动条）
![HTML 报告紧凑总览与五大榜单](assets/preview-overview.png)

### 排除关键词筛选 + 展开节点详情抽屉
![HTML 报告排除筛选与详情抽屉](assets/preview-filter-detail.png)

### 宽表明细视图（冻结前两列，容器内限高滚动）
![HTML 报告宽表明细视图](assets/preview-wide.png)

---

## 核心功能

- **开箱即用与零侵入**：启动自动校验 `Python`/`PyYAML`/`curl.exe`/`mihomo.exe` 并按需官方自动下载；单实例 `mihomo.exe` 监听 `127.0.0.1` 随机端口 + `curl.exe --socks5-hostname` 远端 DNS 解析，测完自动退出清理。
- **输入格式全兼容**：Clash 订阅 URL、本地 `.yaml`（支持 `proxy-groups` / `dialer-proxy` 链式前置）、裸 Clash 节点（`- {...}`，含 IPv6）、Base64 订阅及 `vless/vmess/ss/trojan/hy2/tuic` 链接。
- **质量 + 解锁 + 测速**：出口 IP/归属/属性、Scamalytics 风险分、8 项 AI 与流媒体解锁（ChatGPT / Claude / Gemini / Netflix / Disney+ / YouTube / TikTok / Reddit），以及内置 `CF` / `OVH` / `Hetzner` 主备回退测速（快失败 + 源偏好记忆 + 可调并发）。
- **五大场景榜单**：综合推荐、流媒体推荐 Top 3（全绿优先）、极速推荐 Top 3（纯看速度）、低延迟推荐 Top 3、质量评估 Top 3。
- **清爽可筛选报告**：HTML 默认「紧凑总览」一屏看完（可切「宽表明细」），支持包含/排除多词筛选、状态筛选（全部 / 仅正常 / 仅失败 / 榜单）、表头排序与点击跳转；CSV 为 UTF-8 BOM。

---

## 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--speed` | 关闭 | 开启下行测速（完整质量 + 测速） |
| `--speed-only` | 关闭 | 仅测速模式（跳过质量、风险库与解锁） |
| `--speed-bytes` | `20` | 单节点下载大小 MB（`1~200`） |
| `--speed-timeout` | `10` | 单节点测速超时秒数（`3~120`；单源连接超时 `≤ 4s`） |
| `--speed-concurrency` | `2` | 测速并发数（`1~10`；`1` 为严格串行） |
| `--speed-url` | 空 | 自定义测速下载 URL（指定后不回退） |
| `-c` / `--concurrency` | `20` | IP 质量探测并发数 |
| `--include` / `--exclude` | 空 | 包含 / 额外排除关键词或正则（逗号或 `|` 分隔） |
| `--type` / `--pick` / `--limit` | 空 / 空 / `0` | 按协议、序号（如 `1,3,5-8`）或数量限制过滤 |
| `--list` | 关闭 | 仅预览节点列表，不启动检测 |
| `--dual` / `--ipv6` | 关闭 | 双栈检测 / 仅测 IPv6 出口 |
| `--no-unlock` / `--no-default-exclude` | 关闭 | 跳过解锁检测 / 关闭默认占位节点排除 |
| `--sub-proxy` | 空 | 拉取订阅 URL 时使用的代理 |
| `--stdin` / `--interactive` | 关闭 | 标准输入粘贴 / 交互引导（供 `run.bat` 调用） |
| `--output-dir` / `--mihomo` | `./results` / `./bin/mihomo.exe` | 自定义输出目录 / 内核路径 |

---

## 评分与榜单规则

- **质量分（0–100，每条协议栈独立计分，仅连通 `OK` 参评）**：解锁 `60` + 纯净度 `20` + 属性 `10`（住宅/商业 `10`、移动 `9`、机房 `6`、未知 `5`，代理扣 `3`）+ 延迟 `10`。
- **综合推荐**：`70% 质量 + 30% 速度归一化`（优先 `质量 ≥ 70` 且 `GPT/Claude 任一解锁或总解锁 ≥ 5`）。
- **流媒体推荐**：5 项流媒体（NF 全解锁 / DP / YT / TT / RD）全绿且 `≥ 15 Mbps` 优先，`解锁 70% + 速度 30%`。
- **低延迟推荐**：`延迟 55% + 速度 25% + 质量 20%`（仅测速 `68%/32%`，仅质量 `72%/28%`）。

---

## 目录结构

```text
ip-batch-check/
├── ip_batch_check.py    # 主脚本
├── run.bat              # 双击启动入口（纯 ASCII + CRLF）
├── requirements.txt     # Python 依赖（PyYAML）
├── sample_nodes.txt     # 节点链接示例模板
├── bin/
│   ├── README.md        # mihomo.exe 下载说明
│   └── mihomo.exe       # 自行下载放入（不入库）
└── results/             # 默认报告输出目录（自动创建，不入库）
```

---

## 隐私、安全与协议

- 订阅 URL 写入报告前自动脱敏为 `https://host/***`；`.gitignore` 已拦截 `results/`、`bin/*.exe`、`*.csv`、`*.html`、`*.log` 与本地订阅文件。
- 仅用于测试本人合法拥有或获授权的节点，请勿滥用公共测速源。
- 本项目基于 [MIT License](LICENSE) 开源；内核组件 [Mihomo](https://github.com/MetaCubeX/mihomo) 遵循其上游 GPL-3.0 协议，由用户自行下载使用。
