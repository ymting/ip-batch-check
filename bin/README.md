# Mihomo 内核目录

本仓库不包含 `mihomo.exe` 二进制文件（体积约 64 MB，且上游遵循 GPL-3.0 协议）。

## 获取步骤

1. 打开官方发布页：<https://github.com/MetaCubeX/mihomo/releases>
2. 下载适用于 Windows 的压缩包（推荐兼容性最好的版本）：
   - `mihomo-windows-amd64-compatible-v*.zip`（通用 x86_64）
   - 若为 ARM64 设备，请下载 `mihomo-windows-arm64-v*.zip`
3. 解压出可执行文件，重命名为 **`mihomo.exe`** 并放到当前 `bin/` 目录：
   ```text
   ip-batch-check/bin/mihomo.exe
   ```
4. （可选）建议在发布页核对对应压缩包的 `SHA256` 校验值。

你也可以不放在此处，改为运行时通过 `--mihomo "D:\path\to\mihomo.exe"` 指定路径。
