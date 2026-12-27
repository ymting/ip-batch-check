#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Windows 批量节点 / Clash 订阅 IP 质量检测工具（基于单实例 Mihomo 多端口隔离 + 系统 curl.exe）。

核心特性：
1. 支持输入：Clash 订阅 URL、本地 YAML 文件、Base64 订阅、多行节点链接（vless/vmess/ss/trojan/hy2/tuic）。
2. 支持灵活过滤：--include、--exclude（内置机场提示节点过滤）、--type、--pick、--limit、--list 预览。
3. 零系统代理侵入：单实例临时拉起 mihomo.exe，每个节点绑定独立回环端口，测完自动退出并清理临时目录。
4. 远端 DNS 解析：全部检测通过 curl.exe --socks5-hostname 发起，避免本地 DNS 泄漏。
5. 输出精简报告：终端汇总表 + UTF-8 CSV(BOM) / 可筛选可排序 HTML 报告。
6. 隐私保护：报告中不记录包含 token 的原始订阅 URL。
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import datetime as dt
import html
import importlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

# Windows 控制台强制使用 UTF-8，提前执行以确保缺失 PyYAML 等提示不乱码
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

try:
    import yaml
except ModuleNotFoundError:
    print("[环境检查] 未检测到 PyYAML 依赖，正在尝试自动安装...")
    is_interactive_arg = "--interactive" in sys.argv
    installed_yaml = False
    if is_interactive_arg or sys.stdin.isatty():
        install_res = subprocess.run(
            [sys.executable, "-m", "pip", "install", "PyYAML>=6.0"],
            check=False,
        )
        if install_res.returncode == 0:
            importlib.invalidate_caches()
            try:
                import yaml
                installed_yaml = True
            except ModuleNotFoundError:
                installed_yaml = False
    if not installed_yaml:
        print("[错误] PyYAML 安装失败或无法自动安装，请手动执行以下命令之一：", file=sys.stderr)
        print("       python -m pip install -r requirements.txt", file=sys.stderr)
        print(
            "       python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple",
            file=sys.stderr,
        )
        if is_interactive_arg:
            print("\n请按任意键退出...", end="", flush=True)
        raise SystemExit(1)

# ---------- 全局常量 ----------
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MIHOMO_PATH = SCRIPT_DIR / "bin" / "mihomo.exe"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "results"
DEFAULT_CURL_BIN = "curl.exe" if os.name == "nt" else "curl"
DEFAULT_USER_AGENT = "clash-verge/v2.2.3"
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# 默认排除机场常见的信息/公告类占位节点（可通过 --no-default-exclude 关闭）
DEFAULT_EXCLUDE_PATTERN = (
    r"(剩余|流量|到期|过期|套餐|官网|网址|公告|通知|群组|频道|客服|重置|"
    r"更新订阅|续费|地址|教程|邀请|防失联|Traffic|Expire|Website|Reset|Subscription)"
)

# 支持解析的节点分享协议前缀
URI_PREFIXES = ("vless://", "vmess://", "ss://", "trojan://", "hysteria2://", "hy2://", "tuic://")


# ---------- 基础辅助函数 ----------
def mask_url(raw: str) -> str:
    """对 URL 的查询参数与路径敏感 token 做脱敏，避免报告泄漏订阅凭据。"""
    if not raw.startswith(("http://", "https://")):
        return raw
    parsed = urllib.parse.urlparse(raw)
    return f"{parsed.scheme}://{parsed.netloc}/***"


def safe_b64decode(text: str) -> str:
    """兼容 URL-Safe 与缺少等号填充的 Base64 解码。"""
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    pad_len = (-len(cleaned)) % 4
    cleaned += "=" * pad_len
    return base64.b64decode(cleaned).decode("utf-8", errors="ignore")


def to_bool(value: Any) -> bool:
    """将分享链接中的布尔字符串转换为 bool。"""
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def normalize_keyword_pattern(raw_pattern: str) -> str:
    """允许用户用英文/中文逗号或竖线分隔关键词，并保持合法正则可用。"""
    if not raw_pattern:
        return ""
    if any(ch in raw_pattern for ch in ("(", ")", "[", "]", "+", "?", "^", "$", "\\", "|")):
        return raw_pattern
    parts = [p.strip() for p in re.split(r"[,，;；]+", raw_pattern) if p.strip()]
    return "|".join(re.escape(p) for p in parts)


def find_free_ports(count: int, start_port: int = 41000) -> list[int]:
    """探测本机空闲 TCP 回环端口，避免与现有代理或服务冲突。"""
    ports: list[int] = []
    candidate = start_port
    while len(ports) < count and candidate < 65000:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", candidate))
                ports.append(candidate)
            except OSError:
                pass
        candidate += 1
    if len(ports) < count:
        raise RuntimeError(f"无法分配足够的空闲端口（需要 {count} 个，仅找到 {len(ports)} 个）")
    return ports


def deduplicate_proxy_names(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """为同名节点追加序号后缀，避免 Mihomo listeners 映射冲突。"""
    counter: dict[str, int] = {}
    result: list[dict[str, Any]] = []
    for raw_proxy in proxies:
        if not isinstance(raw_proxy, dict):
            continue
        p = dict(raw_proxy)
        # 过滤非法非数字端口与空字段（direct 出站无需 server/port）
        if not p.get("type"):
            continue
        if str(p.get("type")).lower() != "direct":
            if not p.get("server") or not p.get("port"):
                continue
            try:
                p["port"] = int(p["port"])
            except (TypeError, ValueError):
                continue
        base_name = str(p.get("name") or f"{p['type']}-{p.get('server', 'local')}:{p.get('port', 0)}").strip()
        idx = counter.get(base_name, 0) + 1
        counter[base_name] = idx
        p["name"] = base_name if idx == 1 else f"{base_name} ({idx})"
        result.append(p)
    return result


# ---------- 分享链接解析为 Mihomo Proxy 字典 ----------
def parse_vmess_uri(uri: str) -> dict[str, Any] | None:
    """解析 vmess:// Base64 JSON 链接。"""
    payload = uri[len("vmess://"):].split("#", 1)[0].strip()
    data = json.loads(safe_b64decode(payload))
    server = str(data.get("add") or "").strip()
    port = int(data.get("port") or 0)
    uuid = str(data.get("id") or "").strip()
    if not (server and port and uuid):
        return None
    net = str(data.get("net") or "tcp").lower()
    tls_on = str(data.get("tls") or "").lower() == "tls"
    proxy: dict[str, Any] = {
        "name": str(data.get("ps") or f"vmess-{server}:{port}").strip(),
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": uuid,
        "alterId": int(data.get("aid") or 0),
        "cipher": str(data.get("scy") or "auto"),
        "udp": True,
        "tls": tls_on,
        "network": net,
    }
    sni = str(data.get("sni") or data.get("host") or "").strip()
    if tls_on and sni:
        proxy["servername"] = sni
    if data.get("fp"):
        proxy["client-fingerprint"] = str(data["fp"])
    if data.get("alpn"):
        proxy["alpn"] = [x.strip() for x in str(data["alpn"]).split(",") if x.strip()]
    if net == "ws":
        ws_opts: dict[str, Any] = {"path": str(data.get("path") or "/")}
        if data.get("host"):
            ws_opts["headers"] = {"Host": str(data["host"])}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": str(data.get("path") or "")}
    return proxy


def parse_vless_uri(uri: str) -> dict[str, Any] | None:
    """解析 vless:// 链接（支持 Reality / TLS / WS / gRPC / Vision）。"""
    parsed = urllib.parse.urlparse(uri)
    if not (parsed.hostname and parsed.port and parsed.username):
        return None
    qs = urllib.parse.parse_qs(parsed.query)
    qget = lambda k, d="": qs.get(k, [d])[0]
    name = urllib.parse.unquote(parsed.fragment or f"vless-{parsed.hostname}:{parsed.port}").strip()
    security = qget("security", "none").lower()
    net = qget("type", "tcp").lower()

    proxy: dict[str, Any] = {
        "name": name,
        "type": "vless",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "uuid": urllib.parse.unquote(parsed.username),
        "udp": True,
        "network": "tcp" if net == "raw" else net,
    }
    if qget("flow"):
        proxy["flow"] = qget("flow")
    if security in ("tls", "reality"):
        proxy["tls"] = True
        sni = qget("sni") or qget("peer")
        if sni:
            proxy["servername"] = sni
        if qget("fp"):
            proxy["client-fingerprint"] = qget("fp")
        if qget("alpn"):
            proxy["alpn"] = [x.strip() for x in urllib.parse.unquote(qget("alpn")).split(",") if x.strip()]
        if to_bool(qget("allowInsecure")) or to_bool(qget("insecure")):
            proxy["skip-cert-verify"] = True
    if security == "reality":
        reality_opts: dict[str, Any] = {"public-key": qget("pbk")}
        if qget("sid"):
            reality_opts["short-id"] = qget("sid")
        proxy["reality-opts"] = reality_opts
    if net == "ws":
        ws_opts: dict[str, Any] = {"path": urllib.parse.unquote(qget("path", "/"))}
        if qget("host"):
            ws_opts["headers"] = {"Host": qget("host")}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["grpc-opts"] = {"grpc-service-name": urllib.parse.unquote(qget("serviceName") or qget("path", ""))}
    elif net in ("h2", "http"):
        h2_opts: dict[str, Any] = {"path": urllib.parse.unquote(qget("path", "/"))}
        if qget("host"):
            h2_opts["host"] = [h.strip() for h in qget("host").split(",") if h.strip()]
        proxy["h2-opts"] = h2_opts
    return proxy


def parse_ss_uri(uri: str) -> dict[str, Any] | None:
    """解析 ss:// 链接（兼容 SIP002 与传统全 Base64 格式）。"""
    rest = uri[len("ss://"):]
    name = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        name = urllib.parse.unquote(frag).strip()
    rest = rest.split("?", 1)[0].strip()

    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = safe_b64decode(userinfo)
        if ":" not in userinfo:
            return None
        cipher, password = userinfo.split(":", 1)
        cipher = urllib.parse.unquote(cipher)
        password = urllib.parse.unquote(password)
    else:
        decoded = safe_b64decode(rest)
        if "@" not in decoded:
            return None
        userinfo, hostport = decoded.rsplit("@", 1)
        if ":" not in userinfo:
            return None
        cipher, password = userinfo.split(":", 1)

    parsed_hp = urllib.parse.urlparse(f"//{hostport}")
    if not (parsed_hp.hostname and parsed_hp.port):
        return None
    return {
        "name": name or f"ss-{parsed_hp.hostname}:{parsed_hp.port}",
        "type": "ss",
        "server": parsed_hp.hostname,
        "port": int(parsed_hp.port),
        "cipher": cipher,
        "password": password,
        "udp": True,
    }


def parse_trojan_uri(uri: str) -> dict[str, Any] | None:
    """解析 trojan:// 链接。"""
    parsed = urllib.parse.urlparse(uri)
    if not (parsed.hostname and parsed.port and parsed.username):
        return None
    qs = urllib.parse.parse_qs(parsed.query)
    qget = lambda k, d="": qs.get(k, [d])[0]
    name = urllib.parse.unquote(parsed.fragment or f"trojan-{parsed.hostname}:{parsed.port}").strip()
    proxy: dict[str, Any] = {
        "name": name,
        "type": "trojan",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "password": urllib.parse.unquote(parsed.username),
        "udp": True,
    }
    sni = qget("sni") or qget("peer")
    if sni:
        proxy["sni"] = sni
    if qget("fp"):
        proxy["client-fingerprint"] = qget("fp")
    if to_bool(qget("allowInsecure")) or to_bool(qget("insecure")):
        proxy["skip-cert-verify"] = True
    if qget("alpn"):
        proxy["alpn"] = [x.strip() for x in urllib.parse.unquote(qget("alpn")).split(",") if x.strip()]
    net = qget("type", "tcp").lower()
    if net == "ws":
        proxy["network"] = "ws"
        ws_opts: dict[str, Any] = {"path": urllib.parse.unquote(qget("path", "/"))}
        if qget("host"):
            ws_opts["headers"] = {"Host": qget("host")}
        proxy["ws-opts"] = ws_opts
    elif net == "grpc":
        proxy["network"] = "grpc"
        proxy["grpc-opts"] = {"grpc-service-name": urllib.parse.unquote(qget("serviceName") or qget("path", ""))}
    return proxy


def parse_hy2_uri(uri: str) -> dict[str, Any] | None:
    """解析 hysteria2:// 与 hy2:// 链接。"""
    normalized = "hysteria2://" + uri[len("hy2://"):] if uri.startswith("hy2://") else uri
    parsed = urllib.parse.urlparse(normalized)
    if not (parsed.hostname and parsed.port):
        return None
    qs = urllib.parse.parse_qs(parsed.query)
    qget = lambda k, d="": qs.get(k, [d])[0]
    name = urllib.parse.unquote(parsed.fragment or f"hy2-{parsed.hostname}:{parsed.port}").strip()
    password = urllib.parse.unquote(parsed.username or "")
    if parsed.password:
        password = f"{password}:{urllib.parse.unquote(parsed.password)}"
    proxy: dict[str, Any] = {
        "name": name,
        "type": "hysteria2",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "password": password,
        "udp": True,
    }
    if qget("sni"):
        proxy["sni"] = qget("sni")
    if to_bool(qget("insecure")) or to_bool(qget("allowInsecure")):
        proxy["skip-cert-verify"] = True
    if qget("pinSHA256"):
        proxy["fingerprint"] = qget("pinSHA256")
    if qget("obfs"):
        proxy["obfs"] = qget("obfs")
        if qget("obfs-password"):
            proxy["obfs-password"] = urllib.parse.unquote(qget("obfs-password"))
    mport = qget("mport") or qget("ports")
    if mport:
        proxy["ports"] = mport
    return proxy


def parse_tuic_uri(uri: str) -> dict[str, Any] | None:
    """解析 tuic:// 链接。"""
    parsed = urllib.parse.urlparse(uri)
    if not (parsed.hostname and parsed.port and parsed.username):
        return None
    qs = urllib.parse.parse_qs(parsed.query)
    qget = lambda k, d="": qs.get(k, [d])[0]
    name = urllib.parse.unquote(parsed.fragment or f"tuic-{parsed.hostname}:{parsed.port}").strip()
    proxy: dict[str, Any] = {
        "name": name,
        "type": "tuic",
        "server": parsed.hostname,
        "port": int(parsed.port),
        "uuid": urllib.parse.unquote(parsed.username),
        "password": urllib.parse.unquote(parsed.password or ""),
        "udp": True,
        "congestion-controller": qget("congestion_control", "bbr"),
        "udp-relay-mode": qget("udp_relay_mode", "native"),
    }
    if qget("sni"):
        proxy["sni"] = qget("sni")
    if qget("alpn"):
        proxy["alpn"] = [x.strip() for x in urllib.parse.unquote(qget("alpn")).split(",") if x.strip()]
    if to_bool(qget("allow_insecure")) or to_bool(qget("insecure")):
        proxy["skip-cert-verify"] = True
    return proxy


def parse_single_uri(line: str) -> dict[str, Any] | None:
    """根据协议前缀分发解析单条节点分享链接。"""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    lower = line.lower()
    try:
        if lower.startswith("vmess://"):
            return parse_vmess_uri(line)
        if lower.startswith("vless://"):
            return parse_vless_uri(line)
        if lower.startswith("ss://"):
            return parse_ss_uri(line)
        if lower.startswith("trojan://"):
            return parse_trojan_uri(line)
        if lower.startswith(("hysteria2://", "hy2://")):
            return parse_hy2_uri(line)
        if lower.startswith("tuic://"):
            return parse_tuic_uri(line)
    except Exception as exc:
        print(f"[警告] 跳过无法解析的链接（{line[:28]}...）：{exc}", file=sys.stderr)
    return None


def parse_subscription_data(
    content: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    自动识别 Clash YAML、Base64 订阅或纯文本节点链接列表。
    返回：(proxies, proxy_groups)，保留策略组供链式前置（dialer-proxy）依赖解析。
    """
    # 剔除 UTF-8 BOM 与 Windows 控制台可能混入的 Ctrl+Z (\x1a)，避免末尾节点 YAML 解析丢失
    text = content.lstrip("\ufeff").replace("\x1a", "").strip()
    if not text:
        return [], []

    def _extract_yaml_sub(yaml_text: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
        try:
            doc = yaml.safe_load(yaml_text)
        except yaml.YAMLError:
            return None
        if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
            proxies = deduplicate_proxy_names(doc["proxies"])
            raw_groups = doc.get("proxy-groups")
            groups = [dict(g) for g in raw_groups if isinstance(g, dict) and g.get("name")] if isinstance(raw_groups, list) else []
            return proxies, groups
        return None

    def _is_proxy_dict(obj: Any) -> bool:
        """判断字典是否为有效的 Clash/Mihomo 节点定义。"""
        if not isinstance(obj, dict) or not obj.get("type"):
            return False
        t = str(obj.get("type")).lower()
        return t == "direct" or bool(obj.get("server") and obj.get("port"))

    def _extract_bare_yaml_proxies(yaml_text: str) -> list[dict[str, Any]] | None:
        """
        兼容用户直接从 Clash 配置复制、不带 'proxies:' 头的裸节点片段：
        1) 标准多条 YAML 列表（'- {...}' 或多行块 '- name: ...'）；
        2) 单条字典 '{name: ..., type: ..., server: ..., port: ...}'；
        3) 缩进不一致或混有空行时，逐行兜底解析 '- {...}' / '{...}'。
        """
        stripped_lines = [ln for ln in yaml_text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        if not stripped_lines:
            return None
        # 快速特征过滤：避免把普通非 YAML 文本误送解析
        looks_like_yaml_proxy = any(
            ln.lstrip().startswith(("-", "{")) and ("type:" in ln or "server:" in ln)
            for ln in stripped_lines
        ) or ("type:" in yaml_text and ("server:" in yaml_text or "direct" in yaml_text.lower()))
        if not looks_like_yaml_proxy:
            return None

        # 优先整块解析（保留多行 YAML 块格式支持）
        for candidate in (yaml_text, "proxies:\n" + yaml_text):
            try:
                doc = yaml.safe_load(candidate)
            except yaml.YAMLError:
                continue
            if isinstance(doc, list):
                items = [x for x in doc if _is_proxy_dict(x)]
                if items:
                    return deduplicate_proxy_names(items)
            elif isinstance(doc, dict):
                if isinstance(doc.get("proxies"), list):
                    items = [x for x in doc["proxies"] if _is_proxy_dict(x)]
                    if items:
                        return deduplicate_proxy_names(items)
                elif _is_proxy_dict(doc):
                    return deduplicate_proxy_names([doc])

        # 兜底：逐行剥离前导 '- ' / 尾部 ',' 解析单行内联节点
        line_items: list[dict[str, Any]] = []
        for raw_ln in stripped_lines:
            s = raw_ln.strip()
            if s.startswith("- "):
                s = s[2:].strip()
            s = s.rstrip(",").strip()
            if not s.startswith("{"):
                continue
            try:
                obj = yaml.safe_load(s)
            except yaml.YAMLError:
                continue
            if _is_proxy_dict(obj):
                line_items.append(obj)
        return deduplicate_proxy_names(line_items) if line_items else None

    # 1) 优先尝试完整 Clash YAML（包含 proxies: 字段）
    if "proxies:" in text:
        parsed_yaml = _extract_yaml_sub(text)
        if parsed_yaml is not None:
            return parsed_yaml

    # 2) 纯文本节点链接列表
    if any(p in text.lower() for p in URI_PREFIXES):
        parsed = [p for line in text.splitlines() if (p := parse_single_uri(line))]
        if parsed:
            return deduplicate_proxy_names(parsed), []

    # 3) 无 'proxies:' 头的裸 Clash YAML 节点片段（支持多条 - {...} / 块级 / 单行 {...}）
    bare_yaml = _extract_bare_yaml_proxies(text)
    if bare_yaml:
        return bare_yaml, []

    # 4) Base64 编码订阅文本
    try:
        decoded = safe_b64decode(text)
        if any(p in decoded.lower() for p in URI_PREFIXES):
            parsed = [p for line in decoded.splitlines() if (p := parse_single_uri(line))]
            if parsed:
                return deduplicate_proxy_names(parsed), []
        if "proxies:" in decoded:
            parsed_yaml = _extract_yaml_sub(decoded)
            if parsed_yaml is not None:
                return parsed_yaml
        bare_decoded = _extract_bare_yaml_proxies(decoded)
        if bare_decoded:
            return bare_decoded, []
    except Exception:
        pass

    return [], []


def parse_proxies_from_text(content: str) -> list[dict[str, Any]]:
    """兼容旧调用：仅返回解析出的 proxies 列表。"""
    proxies, _ = parse_subscription_data(content)
    return proxies


def load_source_content(source: str, sub_proxy: str = "") -> str:
  """读取订阅 URL 或本地文件内容（支持可选拉取订阅的代理）。"""
  if source.startswith(("http://", "https://")):
    curl_bin = shutil.which(DEFAULT_CURL_BIN) or DEFAULT_CURL_BIN
    cmd = [curl_bin, "-fsSL", "--max-time", "25", "-A", DEFAULT_USER_AGENT]
    if sub_proxy:
      cmd.extend(["-x", sub_proxy])
    cmd.append(source)
    res = subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if res.returncode == 0 and res.stdout.strip():
      return res.stdout
    # 回退到 urllib，并保持 sub_proxy 一致
    handlers: list[urllib.request.BaseHandler] = []
    if sub_proxy:
      handlers.append(
          urllib.request.ProxyHandler({"http": sub_proxy, "https": sub_proxy})
      )
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(
        source, headers={"User-Agent": DEFAULT_USER_AGENT}
    )
    with opener.open(req, timeout=25) as resp:
      return resp.read().decode("utf-8", errors="replace")

  file_path = Path(source).expanduser()
  if not file_path.is_file():
    raise FileNotFoundError(f"未找到输入文件：{file_path}")
  return file_path.read_text(encoding="utf-8-sig", errors="replace")


# ---------- 过滤逻辑 ----------
def parse_pick_indices(spec: str, max_len: int) -> list[int]:
  """解析类似 '1,3,5-8' 的 1-based 序号表达式，非法输入给出明确 ValueError。"""
  picked: list[int] = []
  seen: set[int] = set()
  for part in re.split(r"[,，\s]+", spec.strip()):
    if not part:
      continue
    if "-" in part:
      left, right = part.split("-", 1)
      if not (left.strip().isdigit() and right.strip().isdigit()):
        raise ValueError(f"--pick 范围格式非法：'{part}'（示例：1,3,5-8）")
      start = max(1, int(left.strip()))
      end = min(max_len, int(right.strip()))
      for i in range(start, end + 1):
        if i not in seen:
          seen.add(i)
          picked.append(i)
    else:
      if not part.isdigit():
        raise ValueError(f"--pick 序号格式非法：'{part}'（示例：1,3,5-8）")
      idx = int(part)
      if 1 <= idx <= max_len and idx not in seen:
        seen.add(idx)
        picked.append(idx)
  return picked


def compile_filter_regex(raw_pattern: str, flag_name: str) -> re.Pattern[str]:
  """编译过滤正则，捕获非法表达式并给出中文报错。"""
  pat = normalize_keyword_pattern(raw_pattern)
  try:
    return re.compile(pat, re.IGNORECASE)
  except re.error as exc:
    raise ValueError(f"{flag_name} 正则表达式非法（{raw_pattern!r}）：{exc}") from exc


def filter_proxies(
    proxies: list[dict[str, Any]],
    include_pat: str = "",
    exclude_pat: str = "",
    type_filter: str = "",
    use_default_exclude: bool = True,
    pick_spec: str = "",
    limit: int = 0,
) -> list[dict[str, Any]]:
    """依次按默认排除、协议类型、include、exclude、pick、limit 过滤节点。"""
    result = list(proxies)

    if use_default_exclude:
        rx_def = re.compile(DEFAULT_EXCLUDE_PATTERN, re.IGNORECASE)
        result = [p for p in result if not rx_def.search(p["name"])]

    if type_filter:
        allowed: set[str] = set()
        for t in re.split(r"[,，\s]+", type_filter.lower()):
            if not t:
                continue
            allowed.add("hysteria2" if t == "hy2" else t)
        result = [p for p in result if str(p.get("type", "")).lower() in allowed]

    if include_pat:
      rx_inc = compile_filter_regex(include_pat, "--include")
      result = [p for p in result if rx_inc.search(p["name"])]

    if exclude_pat:
      rx_exc = compile_filter_regex(exclude_pat, "--exclude")
      result = [p for p in result if not rx_exc.search(p["name"])]

    if pick_spec:
        indices = parse_pick_indices(pick_spec, len(result))
        result = [result[i - 1] for i in indices]

    if limit and limit > 0:
        result = result[:limit]

    return result


# ---------- 系统 curl.exe 代理请求封装 ----------
def classify_curl_error(returncode: int, stderr_text: str) -> str:
  """将 curl.exe 返回码与 stderr 提炼为简短中文失败原因。"""
  err = (stderr_text or "").strip().lower()
  if "timed out" in err or returncode == 28:
    return "超时(可能节点离线/慢)"
  if "could not resolve" in err or "resolve host" in err:
    return "DNS解析失败"
  if "ssl" in err or "tls" in err or "certificate" in err or returncode in (35, 60):
    return "TLS/证书握手失败"
  if "socks" in err or returncode == 97:
    return "SOCKS5代理连接/握手失败"
  if "connection refused" in err or returncode == 7:
    return "连接被拒绝"
  if "reset by peer" in err or "empty reply" in err or returncode in (52, 56):
    return "远端断开/空响应"
  return f"失败(curl={returncode})" if returncode else "连接失败/不支持该协议栈"


def curl_fetch(
    url: str,
    port: int,
    timeout: int = 12,
    include_headers: bool = False,
    follow_redirects: bool = True,
    user_agent: str = BROWSER_USER_AGENT,
    error_out: list[str] | None = None,
) -> tuple[int, str, float]:
  """
    通过指定本地 SOCKS5 端口发起请求（使用 --socks5-hostname 确保远端 DNS 解析）。
    注意：不要传 -4/-6 给 curl，否则会误约束 127.0.0.1 代理地址本身；
    出口协议栈由纯 IPv4/IPv6 目标探测端点（如 api.ipify.org / api6.ipify.org）区分。
    返回：(http_code, body_or_headers_plus_body, elapsed_ms)。
    """
  marker = "__CURL_META__:"
  cmd = [
      DEFAULT_CURL_BIN,
      "-sS",
      "--max-time",
      str(timeout),
      "--socks5-hostname",
      f"127.0.0.1:{port}",
      "-A",
      user_agent,
      "-w",
      f"\n{marker}%{{http_code}}|%{{time_total}}",
  ]
  if follow_redirects:
    cmd.append("-L")
  if include_headers:
    cmd.append("-i")
  cmd.append(url)

  creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
  try:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        timeout=timeout + 4,
    )
  except subprocess.TimeoutExpired:
    if error_out is not None:
      error_out.append("请求超时")
    return 0, "", 0.0
  except OSError as exc:
    if error_out is not None:
      error_out.append(f"调用curl失败:{exc}")
    return 0, "", 0.0

  if proc.returncode != 0 and error_out is not None:
    error_out.append(classify_curl_error(proc.returncode, proc.stderr))

  raw = proc.stdout or ""
  if marker not in raw:
    return 0, raw, 0.0
  content, meta = raw.rsplit(f"\n{marker}", 1)
  parts = meta.strip().split("|")
  http_code = int(parts[0]) if parts and parts[0].isdigit() else 0
  elapsed_ms = float(parts[1]) * 1000.0 if len(parts) > 1 else 0.0
  return http_code, content, elapsed_ms


def parse_cf_trace(text: str) -> dict[str, str]:
    """解析 Cloudflare cdn-cgi/trace 键值对文本。"""
    data: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip()
    return data


# ---------- 单节点 IP 质量与解锁检测 ----------
def check_unlock_netflix(port: int) -> str:
  """Netflix 解锁探测：81280792 为非自制剧，80018499 为自制剧。"""
  code_full, body_full, _ = curl_fetch(
      "https://www.netflix.com/title/81280792", port, timeout=10
  )
  lower_full = body_full.lower()
  if (
      code_full == 200
      and "oh no!" not in lower_full
      and "page-404" not in lower_full
  ):
    m = re.search(r'"requestCountry":\{"id":"([A-Z]{2})"', body_full)
    region = f"[{m.group(1)}]" if m else ""
    return f"全解锁{region}"
  code_org, body_org, _ = curl_fetch(
      "https://www.netflix.com/title/80018499", port, timeout=10
  )
  lower_org = body_org.lower()
  if (
      code_org == 200
      and "oh no!" not in lower_org
      and "page-404" not in lower_org
  ):
    m = re.search(r'"requestCountry":\{"id":"([A-Z]{2})"', body_org)
    region = f"[{m.group(1)}]" if m else ""
    return f"仅自制{region}"
  if code_full == 0 and code_org == 0:
    return "超时"
  return "屏蔽"


def check_unlock_disney(port: int) -> str:
  """Disney+ 解锁探测（检查重定向 Location 与不可用标识）。"""
  code, raw, _ = curl_fetch(
      "https://www.disneyplus.com/",
      port,
      timeout=10,
      include_headers=True,
      follow_redirects=False,
  )
  if code == 0:
    return "超时"
  header_block, _, body_part = raw.partition("\r\n\r\n")
  if not body_part:
    header_block, _, body_part = raw.partition("\n\n")
  m_loc = re.search(r"(?im)^location:\s*(\S+)", header_block)
  location = m_loc.group(1).lower() if m_loc else ""
  if "unavailable" in location or "blocked" in location:
    return "屏蔽"
  if code in (301, 302, 303, 307, 308):
    return "解锁" if "disneyplus.com" in location else f"跳转({code})"
  if code == 200:
    if (
        "not available in your region" in body_part.lower()
        or "service unavailable" in body_part.lower()
    ):
      return "屏蔽"
    return "解锁"
  if code == 403:
    return "屏蔽"
  return f"HTTP {code}"


def check_unlock_youtube(port: int) -> str:
  """YouTube Premium 地区与可用性探测。"""
  code, body, _ = curl_fetch(
      "https://www.youtube.com/premium", port, timeout=10
  )
  if code == 0:
    return "超时"
  if "premium is not available in your country" in body.lower():
    return "无会员"
  m = re.search(r'"countryCode":"([A-Z]{2})"', body)
  if m:
    return f"解锁[{m.group(1)}]"
  return "解锁" if code == 200 else f"HTTP {code}"


def check_unlock_chatgpt(port: int) -> str:
  """ChatGPT 解锁探测（结合 Cloudflare trace 地区与 OpenAI API 状态）。"""
  code_t, body_t, _ = curl_fetch(
      "https://chatgpt.com/cdn-cgi/trace", port, timeout=10
  )
  trace = parse_cf_trace(body_t) if code_t == 200 else {}
  loc = trace.get("loc", "")
  code_a, body_a, _ = curl_fetch(
      "https://ios.chat.openai.com/public-api/mobile/server_status/v1",
      port,
      timeout=10,
  )
  lower = body_a.lower()
  if "unsupported_country" in lower:
    return f"屏蔽[{loc}]" if loc else "屏蔽"
  if code_a == 403 and "vpn" in lower:
    return f"仅APP[{loc}]" if loc else "仅APP"
  if code_a == 200 and "normal" in lower:
    return f"解锁[{loc}]" if loc else "解锁"
  if code_t == 200 and loc in ("CN", "HK", "MO", "RU", "IR", "KP", "BY"):
    return f"屏蔽/仅APP[{loc}]"
  if code_t == 200:
    return f"解锁[{loc}]" if loc else "解锁"
  return "超时"


def check_unlock_claude(port: int) -> str:
  """Claude 解锁探测。"""
  code, body, _ = curl_fetch(
      "https://claude.ai/cdn-cgi/trace", port, timeout=10
  )
  if code == 0:
    return "超时"
  loc = parse_cf_trace(body).get("loc", "")
  if loc in ("CN", "HK", "MO", "RU", "IR", "KP", "BY", "CU", "SY"):
    return f"屏蔽[{loc}]"
  if code == 200:
    return f"解锁[{loc}]" if loc else "解锁"
  return "屏蔽" if code == 403 else f"HTTP {code}"


def check_unlock_gemini(port: int) -> str:
  """Gemini 解锁探测。"""
  code, body, _ = curl_fetch("https://gemini.google.com/", port, timeout=10)
  if code == 0:
    return "超时"
  lower = body.lower()
  if (
      "not available in your country" in lower
      or "isn't available in your country" in lower
  ):
    return "屏蔽"
  if code == 200:
    return "解锁"
  if code == 403:
    return "屏蔽"
  return f"HTTP {code}"


def check_unlock_tiktok(port: int) -> str:
  """TikTok 解锁探测。"""
  code, body, _ = curl_fetch(
      "https://www.tiktok.com/cdn-cgi/trace", port, timeout=10
  )
  if code == 0:
    return "超时"
  loc = parse_cf_trace(body).get("loc", "")
  if loc in ("CN", "HK", "MO", "IN", "RU"):
    return f"屏蔽[{loc}]"
  return (
      f"解锁[{loc}]" if loc else ("解锁" if code == 200 else f"HTTP {code}")
  )


def check_unlock_reddit(port: int) -> str:
  """Reddit 可用性探测。"""
  code, _body, _ = curl_fetch("https://www.reddit.com/", port, timeout=10)
  if code == 0:
    return "超时"
  if code == 200:
    return "解锁"
  if code == 403:
    return "屏蔽/受限"
  return f"HTTP {code}"


def query_scamalytics(ip: str, port: int) -> str:
    """抓取 Scamalytics 公开页面风险分（遇验证/403 诚实返回 N/A，不做绕过）。"""
    code, body, _ = curl_fetch(f"https://scamalytics.com/ip/{ip}", port, timeout=10)
    if code != 200 or not body:
        return "N/A"
    m_score = re.search(r'"score"\s*:\s*"?(\d+)"?', body)
    m_risk = re.search(r'"risk"\s*:\s*"([^"]+)"', body)
    if m_score:
        risk_map = {"low": "低", "medium": "中", "high": "高", "very high": "极高"}
        r_raw = (m_risk.group(1).lower() if m_risk else "").strip()
        return f"{m_score.group(1)}({risk_map.get(r_raw, r_raw or '-')})"
    return "N/A"


# ---------- 单节点下行测速（基于 curl.exe + SOCKS5 零磁盘落盘） ----------
def make_empty_speed_fields() -> dict[str, Any]:
    """初始化节点测速相关字段，确保 JSON/CSV 导出字段严格一致。"""
    return {
        "speed_status": "-",
        "speed_mbps": None,
        "speed_mbs": None,
        "speed_downloaded_mb": None,
        "speed_ttfb_ms": None,
        "speed_duration_s": None,
        "speed_source": "",
        "speed_note": "",
    }


def build_speed_targets(
    speed_bytes_mb: int,
    custom_url: str = "",
) -> list[tuple[str, str, bool]]:
    """
    构造下行测速目标列表：(源标签, 下载 URL, 是否使用 Range 分片)。
    若指定 custom_url 则仅测试该自定义地址，不做擅自回退。
    """
    cleaned_custom = (custom_url or "").strip()
    if cleaned_custom:
        return [("custom", cleaned_custom, False)]

    target_bytes = speed_bytes_mb * 1024 * 1024
    ovh_url = (
        "https://proof.ovh.net/files/10Mb.dat"
        if speed_bytes_mb <= 15
        else "https://proof.ovh.net/files/100Mb.dat"
    )
    return [
        ("CF", f"https://speed.cloudflare.com/__down?bytes={target_bytes}", False),
        ("OVH", ovh_url, True),
        ("Hetzner", "https://ash-speed.hetzner.com/100MB.bin", True),
    ]


def parse_speed_metrics(
    meta_line: str,
    returncode: int,
    stderr_text: str,
    source_label: str,
) -> dict[str, Any]:
    """
    解析 curl -w 输出的测速元数据：
    格式为 http_code|size_download|time_total|time_starttransfer|speed_download。
    使用纯下载耗时（扣除 TTFB）计算平均下行速度，避免握手耗时严重拉低小文件结果。
    """
    res = make_empty_speed_fields()
    res["speed_source"] = source_label

    lines = [ln.strip() for ln in (meta_line or "").splitlines() if ln.strip()]
    raw_meta = lines[-1] if lines else ""
    parts = raw_meta.split("|")
    if len(parts) < 5:
        res["speed_status"] = "FAIL"
        res["speed_note"] = classify_curl_error(returncode, stderr_text)
        return res

    try:
        http_code = int(parts[0])
        size_download = float(parts[1])
        time_total = float(parts[2])
        time_starttransfer = float(parts[3])
        _ = float(parts[4])
    except ValueError:
        res["speed_status"] = "FAIL"
        res["speed_note"] = classify_curl_error(returncode, stderr_text)
        return res

    # 若总耗时显著大于首字节时间，则扣除首字节等待时间以反映真实下行速率
    if time_total > time_starttransfer + 0.05:
        dl_time = time_total - time_starttransfer
    else:
        dl_time = max(time_total, 0.001)
    bps = size_download / dl_time

    if returncode == 0 and http_code in (200, 206) and size_download >= 16 * 1024:
        res["speed_status"] = "OK"
    elif returncode == 28 and size_download >= 256 * 1024:
        res["speed_status"] = "PARTIAL"
        res["speed_note"] = "满时(未下完)"
    else:
        res["speed_status"] = "FAIL"
        if http_code not in (0, 200, 206):
            res["speed_note"] = f"HTTP {http_code}"
        elif size_download < 16 * 1024 and returncode == 0:
            res["speed_note"] = f"响应过小({int(size_download)}B)"
        else:
            res["speed_note"] = classify_curl_error(returncode, stderr_text)

    if res["speed_status"] in ("OK", "PARTIAL"):
        res["speed_mbps"] = round(bps * 8 / 1_000_000, 2)
        res["speed_mbs"] = round(bps / (1024 * 1024), 2)
        res["speed_downloaded_mb"] = round(size_download / (1024 * 1024), 2)
        res["speed_ttfb_ms"] = round(time_starttransfer * 1000)
        res["speed_duration_s"] = round(dl_time, 2)

    return res


class SpeedSourceTracker:
    """
    线程安全的测速源健康度记忆器：
    - 当某个 built-in 源连续失败 ≥ 2 次且其他源已有成功记录时，动态将健康源排在前面；
    - 绝不永久拉黑任何源，仍保留回退链以防单个节点走特定线路差异。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ok_count: dict[str, int] = {}
        self._consec_fail: dict[str, int] = {}

    def order_targets(
        self,
        targets: list[tuple[str, str, bool]],
    ) -> list[tuple[str, str, bool]]:
        if len(targets) <= 1:
            return list(targets)
        with self._lock:
            def _priority(item: tuple[int, tuple[str, str, bool]]) -> tuple[int, int, int]:
                orig_idx, (label, _url, _use_range) = item
                ok_c = self._ok_count.get(label, 0)
                cf = self._consec_fail.get(label, 0)
                # 0=已有成功记录；1=未测或仅单次抖动（保持原顺序）；2=连续失败≥2次降级末尾（仅当存在健康源时）
                has_healthy = any(self._ok_count.get(lbl, 0) > 0 for lbl, _, _ in targets)
                if cf >= 2 and has_healthy:
                    return (2, cf, orig_idx)
                if ok_c > 0:
                    return (0, -ok_c, orig_idx)
                return (1, 0, orig_idx)

            ordered = sorted(enumerate(targets), key=_priority)
            return [t for _, t in ordered]

    def record(self, source_label: str, ok: bool) -> None:
        with self._lock:
            if ok:
                self._ok_count[source_label] = self._ok_count.get(source_label, 0) + 1
                self._consec_fail[source_label] = 0
            else:
                self._consec_fail[source_label] = self._consec_fail.get(source_label, 0) + 1


def measure_node_speed(
    port: int,
    speed_bytes_mb: int = 20,
    timeout: int = 10,
    custom_url: str = "",
    source_tracker: SpeedSourceTracker | None = None,
) -> dict[str, Any]:
    """通过指定 SOCKS5 端口执行下行测速，数据直接丢弃到 os.devnull。"""
    targets = build_speed_targets(speed_bytes_mb, custom_url=custom_url)
    if source_tracker is not None and not (custom_url or "").strip():
        targets = source_tracker.order_targets(targets)
    target_bytes = speed_bytes_mb * 1024 * 1024
    connect_timeout = max(1, min(4, int(timeout)))
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    last_res = make_empty_speed_fields()
    last_res["speed_status"] = "FAIL"
    last_res["speed_note"] = "无可用测速源"

    for source_label, url, use_range in targets:
        cmd = [
            DEFAULT_CURL_BIN,
            "-sS",
            "-L",
            "--connect-timeout",
            str(connect_timeout),
            "--max-time",
            str(timeout),
            "--socks5-hostname",
            f"127.0.0.1:{port}",
            "-A",
            BROWSER_USER_AGENT,
            "-o",
            os.devnull,
            "-w",
            "%{http_code}|%{size_download}|%{time_total}|%{time_starttransfer}|%{speed_download}",
        ]
        if use_range:
            cmd.extend(["-r", f"0-{target_bytes - 1}"])
        cmd.append(url)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
                timeout=timeout + 5,
            )
        except subprocess.TimeoutExpired:
            # 正常情况下 curl 会先返回 rc=28 并带回已下载字节；此处为 Python 外层兜底
            if source_tracker is not None:
                source_tracker.record(source_label, False)
            last_res = make_empty_speed_fields()
            last_res["speed_status"] = "FAIL"
            last_res["speed_source"] = source_label
            last_res["speed_note"] = "测速超时"
            continue
        except OSError as exc:
            last_res = make_empty_speed_fields()
            last_res["speed_status"] = "FAIL"
            last_res["speed_source"] = source_label
            last_res["speed_note"] = f"调用curl失败:{exc}"
            return last_res

        res = parse_speed_metrics(
            proc.stdout or "",
            proc.returncode,
            proc.stderr or "",
            source_label,
        )
        is_ok = res["speed_status"] in ("OK", "PARTIAL")
        if source_tracker is not None:
            source_tracker.record(source_label, is_ok)
        if is_ok:
            return res
        last_res = res

    return last_res


def format_speed_text(row: dict[str, Any]) -> str:
    """将测速结果格式化为终端与报告可读文本。"""
    status = row.get("speed_status", "-")
    if (
        status in ("OK", "PARTIAL")
        and row.get("speed_mbps") is not None
        and row.get("speed_mbs") is not None
    ):
        text = f"{row['speed_mbps']:.1f} Mbps ({row['speed_mbs']:.1f} MB/s)"
        return f"{text} [满时]" if status == "PARTIAL" else text
    if status == "SKIP":
        return str(row.get("speed_note") or "跳过")
    if status == "FAIL":
        return f"失败({row.get('speed_note') or '-'})"
    return "-"


def format_speed_detail(row: dict[str, Any]) -> str:
    """格式化测速下载量与纯下载耗时（例如 10.0MB/0.45s）。"""
    dl_mb = row.get("speed_downloaded_mb")
    dur_s = row.get("speed_duration_s")
    if dl_mb is not None and dur_s is not None:
        return f"{dl_mb:.1f}MB/{dur_s:.2f}s"
    return "-"


# ---------- 节点质量评分、排行榜与综合推荐 ----------
UNLOCK_PLATFORM_KEYS = (
    "chatgpt",
    "claude",
    "gemini",
    "netflix",
    "disney",
    "youtube",
    "tiktok",
    "reddit",
)


def _calc_latency_score(latency_ms: Any) -> float:
    """将延迟（ms）折算为 0~10 分制子项分。"""
    if latency_ms is None:
        return 0.0
    try:
        lat = float(latency_ms)
    except (TypeError, ValueError):
        return 0.0
    if lat <= 200:
        return 10.0
    if lat <= 400:
        return 8.0
    if lat <= 700:
        return 6.0
    if lat <= 1000:
        return 4.0
    if lat <= 1500:
        return 2.0
    return 1.0


def count_unlocked_platforms(row: dict[str, Any]) -> int:
    """统计 8 项常见流媒体与 AI 平台中判定为已解锁的数量。"""
    unlocked = 0
    for key in UNLOCK_PLATFORM_KEYS:
        val = str(row.get(key) or "")
        # 优先拦截含"屏蔽"的结果，避免"屏蔽/仅APP[HK]"等被误判为解锁
        if not val or "屏蔽" in val:
            continue
        if key == "netflix":
            if "全解锁" in val or "仅自制" in val:
                unlocked += 1
        elif key == "chatgpt":
            if "解锁" in val or "仅APP" in val:
                unlocked += 1
        else:
            if "解锁" in val:
                unlocked += 1
    return unlocked


def _has_ai_core_unlock(row: dict[str, Any]) -> bool:
    """判断 ChatGPT 或 Claude 是否至少有一项正常解锁（排除屏蔽）。"""
    gpt = str(row.get("chatgpt") or "")
    claude = str(row.get("claude") or "")
    gpt_ok = bool(gpt) and "屏蔽" not in gpt and "解锁" in gpt
    claude_ok = bool(claude) and "屏蔽" not in claude and "解锁" in claude
    return gpt_ok or claude_ok


def score_node_quality(row: dict[str, Any]) -> float | None:
    """
    计算单条检测记录的 IP 质量综合分（0~100 分，每条协议栈独立计分不串味）：
    - 仅当节点状态为 OK 且实际执行过 IP 质量检测时打分，否则返回 None。
    - 权重：解锁表现 60 + IP 纯净度 20 + IP 属性 10 + 延迟表现 10。
    """
    if row.get("status") != "OK":
        return None
    has_ip_attr = bool(row.get("ip_attr"))
    has_scam = row.get("scamalytics") not in ("", "N/A", None)
    has_unlock = any(row.get(k) not in ("", "-", None) for k in UNLOCK_PLATFORM_KEYS)
    if not (has_ip_attr or has_scam or has_unlock):
        return None

    # 1) IP 纯净度（最高 20 分；无风险分时给中性分 10.0）
    scam_raw = str(row.get("scamalytics") or "")
    m_scam = re.search(r"(\d+(?:\.\d+)?)", scam_raw)
    if m_scam:
        scam_val = max(0.0, min(100.0, float(m_scam.group(1))))
        purity_score = 20.0 * max(0.0, 1.0 - scam_val / 100.0)
    else:
        purity_score = 10.0

    # 2) IP 属性（最高 10 分；严格保证“未知 5”不高于“机房 6”；含代理扣 3 分）
    ip_attr = str(row.get("ip_attr") or "")
    if "住宅" in ip_attr or "商业" in ip_attr:
        attr_score = 10.0
    elif "移动" in ip_attr:
        attr_score = 9.0
    elif "机房" in ip_attr:
        attr_score = 6.0
    else:
        attr_score = 5.0
    if "代理" in ip_attr:
        attr_score = max(0.0, attr_score - 3.0)

    # 3) 解锁表现（最高 60 分；均先排除"屏蔽"避免复合文案误判）
    unlock_score = 0.0
    chatgpt_val = str(row.get("chatgpt") or "")
    if "屏蔽" not in chatgpt_val:
        if "解锁" in chatgpt_val:
            unlock_score += 11.0
        elif "仅APP" in chatgpt_val:
            unlock_score += 5.0

    if "屏蔽" not in str(row.get("claude") or "") and "解锁" in str(row.get("claude") or ""):
        unlock_score += 10.0

    if "屏蔽" not in str(row.get("gemini") or "") and "解锁" in str(row.get("gemini") or ""):
        unlock_score += 8.0

    netflix_val = str(row.get("netflix") or "")
    if "屏蔽" not in netflix_val:
        if "全解锁" in netflix_val:
            unlock_score += 11.0
        elif "仅自制" in netflix_val:
            unlock_score += 5.0

    for key in ("disney", "youtube", "tiktok", "reddit"):
        val = str(row.get(key) or "")
        if "屏蔽" not in val and "解锁" in val:
            unlock_score += 5.0

    # 4) 延迟表现（最高 10 分）
    lat_score = _calc_latency_score(row.get("latency_ms"))

    total = purity_score + attr_score + unlock_score + lat_score
    return round(total, 1)


STREAM_PLATFORM_KEYS = ("netflix", "disney", "youtube", "tiktok", "reddit")


def score_stream_unlock(row: dict[str, Any]) -> tuple[float | None, int, bool]:
    """
    计算 5 项流媒体平台的解锁评分（0~100 分）、已解锁数量与是否全绿：
    - 平台权重：netflix(全解锁30/仅自制12) + disney(20) + youtube(20) + tiktok(18) + reddit(12)。
    - 所有判定先拦截 "屏蔽"，避免 "屏蔽/仅自制" 等复合文案误判为解锁。
    - 返回：(stream_unlock_score, stream_unlocked_count, is_stream_all_green)。
    """
    if row.get("status") != "OK":
        return (None, 0, False)

    vals = {k: str(row.get(k) or "").strip() for k in STREAM_PLATFORM_KEYS}
    if all(v in ("", "-") for v in vals.values()):
        return (None, 0, False)

    score = 0.0
    unlocked_count = 0

    nf_val = vals["netflix"]
    nf_full = False
    if nf_val and "屏蔽" not in nf_val:
        if "全解锁" in nf_val:
            score += 30.0
            unlocked_count += 1
            nf_full = True
        elif "仅自制" in nf_val:
            score += 12.0
            unlocked_count += 1

    weights = {
        "disney": 20.0,
        "youtube": 20.0,
        "tiktok": 18.0,
        "reddit": 12.0,
    }
    other_all_ok = True
    for key, weight in weights.items():
        val = vals[key]
        if val and "屏蔽" not in val and "解锁" in val:
            score += weight
            unlocked_count += 1
        else:
            other_all_ok = False

    is_all_green = nf_full and other_all_ok
    return (round(score, 1), unlocked_count, is_all_green)


def _calc_latency_norm(latency_ms: float, min_lat: float) -> float:
    """
    计算低延迟归一化分（0~100）：兼顾绝对延迟体验与本批相对最优延迟表现。
    """
    lat = max(1.0, float(latency_ms))
    base = max(1.0, float(min_lat))
    lat_abs = 100.0 * (1.0 / (1.0 + lat / 400.0))
    lat_rel = 100.0 * (base / lat)
    return 0.5 * lat_abs + 0.5 * lat_rel


def compute_rankings(results: list[dict[str, Any]]) -> dict[str, Any]:
    """
    基于每条栈独立计分后的快照计算排行榜、综合分、推荐节点与徽章映射：
    - 表格每条栈保留自身独立质量分/综合分，绝不把 IPv6 的 0(低) 或未知属性串到 IPv4 上；
    - 排行榜按节点 index 去重（每个节点仅以最优真实 OK 栈参评，不跨栈拼接字段）；
    - 综合推荐权重：70% 质量 + 30% 速度归一化（优先在质量≥70 且解锁达标节点中挑选）；
    - 新增：流媒体推荐 Top 3（全绿优先，70%解锁 + 30%速度）与低延迟推荐 Top 3（延迟优先）。
    """
    row_snapshots: list[dict[str, Any]] = []
    for row in results:
        idx = int(row["index"])
        stack = str(row.get("stack") or "")
        q_score = score_node_quality(row)
        s_unlock_score, s_unlocked_cnt, s_all_green = score_stream_unlock(row)
        raw_speed = row.get("speed_mbps")
        try:
            spd_val = float(raw_speed) if raw_speed is not None else None
        except (TypeError, ValueError):
            spd_val = None
        raw_lat = row.get("latency_ms")
        try:
            lat_val = float(raw_lat) if raw_lat is not None else None
        except (TypeError, ValueError):
            lat_val = None

        row_snapshots.append({
            "index": idx,
            "stack": stack,
            "name": str(row.get("name") or ""),
            "type": str(row.get("type") or ""),
            "status": str(row.get("status") or ""),
            "latency_ms": lat_val,
            "exit_ip": str(row.get("exit_ip") or ""),
            "country": str(row.get("country") or ""),
            "city": str(row.get("city") or ""),
            "asn": str(row.get("asn") or ""),
            "ip_attr": str(row.get("ip_attr") or ""),
            "scamalytics": str(row.get("scamalytics") or "N/A"),
            "unlocked_count": count_unlocked_platforms(row),
            "ai_core_ok": _has_ai_core_unlock(row),
            "quality_score": q_score,
            "stream_unlock_score": s_unlock_score,
            "stream_unlocked_count": s_unlocked_cnt,
            "is_stream_all_green": s_all_green,
            "speed_status": str(row.get("speed_status") or "-"),
            "speed_mbps": spd_val,
            "speed_mbs": row.get("speed_mbs"),
            "speed_downloaded_mb": row.get("speed_downloaded_mb"),
            "speed_duration_s": row.get("speed_duration_s"),
            "speed_source": str(row.get("speed_source") or ""),
            "speed_note": str(row.get("speed_note") or ""),
        })

    # 仅允许连通正常的栈行参与打分与榜单
    ok_rows = [s for s in row_snapshots if s["status"] == "OK"]
    lat_sort_key = lambda n: n["latency_ms"] if n["latency_ms"] is not None else 999999.0

    def _calc_speed_norm(snap: dict[str, Any], max_spd: float) -> float:
        if max_spd <= 0 or snap["speed_mbps"] is None:
            return 0.0
        partial_factor = 0.85 if snap["speed_status"] == "PARTIAL" else 1.0
        return 100.0 * (snap["speed_mbps"] / max_spd) * partial_factor

    def _has_valid_speed(snap: dict[str, Any]) -> bool:
        return (
            snap["speed_status"] in ("OK", "PARTIAL")
            and snap["speed_mbps"] is not None
            and snap["speed_mbps"] > 0
        )

    # 按行键 (index, stack) 保存独立质量分与综合分，确保双栈绝不串味
    row_quality_map: dict[tuple[int, str], float] = {
        (s["index"], s["stack"]): s["quality_score"]
        for s in ok_rows
        if s["quality_score"] is not None
    }
    row_overall_map: dict[tuple[int, str], float] = {}

    # 速度候选池：按节点 index 去重，保留速度最快的那条完整真实栈记录
    speed_best_by_idx: dict[int, dict[str, Any]] = {}
    for s in ok_rows:
        if not _has_valid_speed(s):
            continue
        prev = speed_best_by_idx.get(s["index"])
        if prev is None or (s["speed_mbps"], -lat_sort_key(s)) > (prev["speed_mbps"], -lat_sort_key(prev)):
            speed_best_by_idx[s["index"]] = s
    top_speed_pool = sorted(
        speed_best_by_idx.values(),
        key=lambda n: (-n["speed_mbps"], lat_sort_key(n), n["index"]),
    )
    max_speed = max(n["speed_mbps"] for n in top_speed_pool) if top_speed_pool else 0.0

    # 质量候选池：按节点 index 去重，保留质量分最高的那条完整真实栈记录（不跨栈拼接）
    quality_best_by_idx: dict[int, dict[str, Any]] = {}
    for s in ok_rows:
        if s["quality_score"] is None:
            continue
        # 若本次测速已存在成功节点，则质量榜单优先排除测速失败（FAIL）的节点
        if top_speed_pool and s["speed_status"] == "FAIL":
            continue
        prev = quality_best_by_idx.get(s["index"])
        if prev is None or (s["quality_score"], -lat_sort_key(s)) > (prev["quality_score"], -lat_sort_key(prev)):
            quality_best_by_idx[s["index"]] = s
    if not quality_best_by_idx:
        for s in ok_rows:
            if s["quality_score"] is None:
                continue
            prev = quality_best_by_idx.get(s["index"])
            if prev is None or (s["quality_score"], -lat_sort_key(s)) > (prev["quality_score"], -lat_sort_key(prev)):
                quality_best_by_idx[s["index"]] = s
    top_quality_pool = sorted(
        quality_best_by_idx.values(),
        key=lambda n: (-n["quality_score"], lat_sort_key(n), n["index"]),
    )

    # 流媒体推荐候选池：至少存在一条 stream_unlock_score is not None 的 OK 行时计算
    stream_all_ok = [s for s in ok_rows if s["stream_unlock_score"] is not None]
    top_stream_pool: list[dict[str, Any]] = []
    if stream_all_ok:
        stream_candidates = (
            [s for s in stream_all_ok if s["speed_status"] != "FAIL"]
            if top_speed_pool
            else list(stream_all_ok)
        )
        if not stream_candidates:
            stream_candidates = list(stream_all_ok)

        stream_best_by_idx: dict[int, dict[str, Any]] = {}
        for s in stream_candidates:
            cand = dict(s)
            if top_speed_pool:
                if _has_valid_speed(s):
                    spd_norm = _calc_speed_norm(s, max_speed)
                    stream_score = round(0.70 * s["stream_unlock_score"] + 0.30 * spd_norm, 1)
                    if s["is_stream_all_green"] and s["speed_mbps"] >= 15.0:
                        stream_tier = 0
                    elif s["is_stream_all_green"]:
                        stream_tier = 1
                    else:
                        stream_tier = 2
                else:
                    # 存在测速结果但当前栈无有效速度（如 SKIP/-），速度归一化按 0 计
                    stream_score = round(0.70 * s["stream_unlock_score"], 1)
                    stream_tier = 1 if s["is_stream_all_green"] else 2
            else:
                stream_score = round(s["stream_unlock_score"], 1)
                stream_tier = 0 if s["is_stream_all_green"] else 1

            cand["stream_score"] = stream_score
            cand["stream_tier"] = stream_tier

            rank_key = (
                cand["stream_tier"],
                -cand["stream_score"],
                -(cand["speed_mbps"] if _has_valid_speed(cand) else 0.0),
                lat_sort_key(cand),
            )
            prev = stream_best_by_idx.get(cand["index"])
            if prev is None:
                stream_best_by_idx[cand["index"]] = cand
            else:
                prev_key = (
                    prev["stream_tier"],
                    -prev["stream_score"],
                    -(prev["speed_mbps"] if _has_valid_speed(prev) else 0.0),
                    lat_sort_key(prev),
                )
                if rank_key < prev_key:
                    stream_best_by_idx[cand["index"]] = cand

        top_stream_pool = sorted(
            stream_best_by_idx.values(),
            key=lambda n: (
                n["stream_tier"],
                -n["stream_score"],
                -(n["speed_mbps"] if _has_valid_speed(n) else 0.0),
                lat_sort_key(n),
                n["index"],
            ),
        )

    # 低延迟推荐候选池：延迟权重最高，其次速度，最后质量分
    lat_all_ok = [s for s in ok_rows if s["latency_ms"] is not None]
    top_latency_pool: list[dict[str, Any]] = []
    latency_mode = "none"
    if lat_all_ok:
        lat_candidates = (
            [s for s in lat_all_ok if s["speed_status"] != "FAIL"]
            if top_speed_pool
            else list(lat_all_ok)
        )
        if not lat_candidates:
            lat_candidates = list(lat_all_ok)

        min_lat = max(1.0, min(s["latency_ms"] for s in lat_candidates))
        has_any_spd_in_lat = bool(top_speed_pool) and any(_has_valid_speed(s) for s in lat_candidates)
        has_any_q_in_lat = any(s["quality_score"] is not None for s in lat_candidates)
        if has_any_spd_in_lat and has_any_q_in_lat:
            latency_mode = "balanced"
        elif has_any_spd_in_lat:
            latency_mode = "speed_only"
        elif has_any_q_in_lat:
            latency_mode = "quality_only"
        else:
            latency_mode = "latency_only"

        lat_best_by_idx: dict[int, dict[str, Any]] = {}
        for s in lat_candidates:
            cand = dict(s)
            lat_norm = _calc_latency_norm(s["latency_ms"], min_lat)
            has_spd = bool(top_speed_pool) and _has_valid_speed(s)
            has_q = s["quality_score"] is not None
            if has_spd and has_q:
                spd_norm = _calc_speed_norm(s, max_speed)
                lat_score = round(0.55 * lat_norm + 0.25 * spd_norm + 0.20 * s["quality_score"], 1)
            elif has_spd:
                spd_norm = _calc_speed_norm(s, max_speed)
                lat_score = round(0.68 * lat_norm + 0.32 * spd_norm, 1)
            elif has_q:
                lat_score = round(0.72 * lat_norm + 0.28 * s["quality_score"], 1)
            else:
                lat_score = round(lat_norm, 1)

            cand["lat_norm"] = round(lat_norm, 1)
            cand["latency_score"] = lat_score

            rank_key = (
                -cand["latency_score"],
                lat_sort_key(cand),
                -(cand["speed_mbps"] if _has_valid_speed(cand) else 0.0),
            )
            prev = lat_best_by_idx.get(cand["index"])
            if prev is None:
                lat_best_by_idx[cand["index"]] = cand
            else:
                prev_key = (
                    -prev["latency_score"],
                    lat_sort_key(prev),
                    -(prev["speed_mbps"] if _has_valid_speed(prev) else 0.0),
                )
                if rank_key < prev_key:
                    lat_best_by_idx[cand["index"]] = cand

        top_latency_pool = sorted(
            lat_best_by_idx.values(),
            key=lambda n: (
                -n["latency_score"],
                lat_sort_key(n),
                -(n["speed_mbps"] if _has_valid_speed(n) else 0.0),
                n["index"],
            ),
        )

    top_speed = [dict(n) for n in top_speed_pool[:3]]
    top_quality = [dict(n) for n in top_quality_pool[:3]]
    top_stream = [dict(n) for n in top_stream_pool[:3]]
    top_latency = [dict(n) for n in top_latency_pool[:3]]

    # 按行计算综合分（确保表格内每条栈的综合分与其自身质量分、速度严格对应）
    both_rows = [
        s for s in ok_rows
        if s["quality_score"] is not None and _has_valid_speed(s)
    ]

    recommended: dict[str, Any] | None = None
    rec_mode = "none"
    rec_reason = ""

    if top_quality_pool and top_speed_pool and both_rows:
        # 情况 1：既有质量分又有速度分，改为 70% 质量 + 30% 速度归一化
        for s in both_rows:
            key = (s["index"], s["stack"])
            spd_norm = _calc_speed_norm(s, max_speed)
            row_overall_map[key] = round(0.70 * s["quality_score"] + 0.30 * spd_norm, 1)

        # 按节点 index 去重保留综合分最高的真实栈记录
        both_best_by_idx: dict[int, dict[str, Any]] = {}
        for s in both_rows:
            ov = row_overall_map[(s["index"], s["stack"])]
            prev = both_best_by_idx.get(s["index"])
            if prev is None or (ov, s["quality_score"], -lat_sort_key(s)) > (
                row_overall_map[(prev["index"], prev["stack"])],
                prev["quality_score"],
                -lat_sort_key(prev),
            ):
                both_best_by_idx[s["index"]] = s

        both_ranked = sorted(
            both_best_by_idx.values(),
            key=lambda n: (-row_overall_map[(n["index"], n["stack"])], -n["quality_score"], lat_sort_key(n), n["index"]),
        )
        # 推荐门槛：优先在质量 ≥ 70 且（GPT/Claude 任一解锁或总解锁 ≥ 5）的节点中挑选
        qualified_ranked = [
            n for n in both_ranked
            if n["quality_score"] >= 70.0 and (n["ai_core_ok"] or n["unlocked_count"] >= 5)
        ]
        chosen = qualified_ranked[0] if qualified_ranked else both_ranked[0]
        recommended = dict(chosen)
        recommended["overall_score"] = row_overall_map[(chosen["index"], chosen["stack"])]
        rec_mode = "balanced"
        lat_disp = f"{round(recommended['latency_ms'])}" if recommended["latency_ms"] is not None else "-"
        prefix = (
            f"兼顾质量 {recommended['quality_score']:.1f} 分与速度 {recommended['speed_mbps']:.1f} Mbps，延迟 {lat_disp} ms"
            if qualified_ranked
            else f"无节点满足优选门槛(质量≥70且AI/解锁达标)，兜底推荐：质量 {recommended['quality_score']:.1f} 分 / 速度 {recommended['speed_mbps']:.1f} Mbps"
        )
        rec_reason = prefix
    elif top_speed_pool:
        # 情况 2：仅测速模式，按 80% 速度 + 20% 延迟计算
        for s in ok_rows:
            if not _has_valid_speed(s):
                continue
            spd_norm = _calc_speed_norm(s, max_speed)
            lat_score_100 = _calc_latency_score(s["latency_ms"]) * 10.0
            row_overall_map[(s["index"], s["stack"])] = round(0.80 * spd_norm + 0.20 * lat_score_100, 1)
        spd_ranked = sorted(
            top_speed_pool,
            key=lambda n: (-row_overall_map[(n["index"], n["stack"])], -n["speed_mbps"], lat_sort_key(n), n["index"]),
        )
        recommended = dict(spd_ranked[0])
        recommended["overall_score"] = row_overall_map[(recommended["index"], recommended["stack"])]
        rec_mode = "speed_only"
        rec_reason = (
            "仅测速模式未评质量，综合速度与延迟推荐"
            if not top_quality_pool
            else "无同时具备质量与测速的节点，暂按速度与延迟推荐"
        )
    elif top_quality_pool:
        # 情况 3：仅质量检测模式，综合分直接取质量分
        for (i, st), q in row_quality_map.items():
            row_overall_map[(i, st)] = q
        recommended = dict(top_quality_pool[0])
        recommended["overall_score"] = row_overall_map[(recommended["index"], recommended["stack"])]
        rec_mode = "quality_only"
        rec_reason = "未执行测速，按质量综合分推荐"

    # 兼容 index 级汇总字典（供需要按节点查询的调用方使用）
    quality_by_idx: dict[int, float] = {
        idx: n["quality_score"] for idx, n in quality_best_by_idx.items()
    }
    overall_by_idx: dict[int, float] = {}
    for (i, _st), ov in row_overall_map.items():
        if i not in overall_by_idx or ov > overall_by_idx[i]:
            overall_by_idx[i] = ov

    # 回填榜单条目的综合分
    for item in top_speed:
        item["overall_score"] = row_overall_map.get((item["index"], item["stack"]))
    for item in top_quality:
        item["overall_score"] = row_overall_map.get((item["index"], item["stack"]))
    for item in top_stream:
        item["overall_score"] = row_overall_map.get((item["index"], item["stack"]))
    for item in top_latency:
        item["overall_score"] = row_overall_map.get((item["index"], item["stack"]))

    # 按精确栈键 (index, stack) 绑定徽章，防止双栈节点串味
    badges_by_key: dict[tuple[int, str], list[tuple[str, str]]] = {}
    if recommended is not None:
        badges_by_key.setdefault((recommended["index"], recommended["stack"]), []).append(("rec", "推荐"))
    if top_stream:
        badges_by_key.setdefault((top_stream[0]["index"], top_stream[0]["stack"]), []).append(("stream", "流媒体"))
    if top_latency:
        badges_by_key.setdefault((top_latency[0]["index"], top_latency[0]["stack"]), []).append(("latency", "低延迟"))
    for rank, item in enumerate(top_speed, start=1):
        badges_by_key.setdefault((item["index"], item["stack"]), []).append(("speed", f"速度#{rank}"))
    for rank, item in enumerate(top_quality, start=1):
        badges_by_key.setdefault((item["index"], item["stack"]), []).append(("quality", f"质量#{rank}"))

    # 兼容旧 badges_by_idx 结构
    badges_by_idx: dict[int, list[tuple[str, str]]] = {}
    for (i, _st), blist in badges_by_key.items():
        cur = badges_by_idx.setdefault(i, [])
        for b in blist:
            if b not in cur:
                cur.append(b)

    return {
        "top_speed": top_speed,
        "top_quality": top_quality,
        "top_stream": top_stream,
        "top_latency": top_latency,
        "recommended": recommended,
        "rec_mode": rec_mode,
        "rec_reason": rec_reason,
        "latency_mode": latency_mode,
        "badges_by_key": badges_by_key,
        "badges_by_idx": badges_by_idx,
        "row_quality_map": row_quality_map,
        "row_overall_map": row_overall_map,
        "quality_by_idx": quality_by_idx,
        "overall_by_idx": overall_by_idx,
        "featured_count": len(badges_by_key),
    }


def check_one_node(
    index: int,
    proxy: dict[str, Any],
    port: int,
    ip_ver: str = "4",
    check_unlock: bool = True,
    skip_ip_meta: bool = False,
) -> dict[str, Any]:
    """对单个节点端口执行连通性、IP 质量与解锁检测，返回结构化结果字典。"""
    row: dict[str, Any] = {
        "index": index,
        "name": proxy["name"],
        "type": str(proxy.get("type", "")),
        "stack": f"IPv{ip_ver}" if ip_ver in ("4", "6") else "AUTO",
        "status": "FAIL",
        "latency_ms": None,
        "exit_ip": "",
        "country": "",
        "city": "",
        "asn": "",
        "org": "",
        "ip_attr": "",
        "scamalytics": "N/A",
        "netflix": "-",
        "disney": "-",
        "youtube": "-",
        "chatgpt": "-",
        "claude": "-",
        "gemini": "-",
        "tiktok": "-",
        "reddit": "-",
        "note": "",
        **make_empty_speed_fields(),
    }

    # 1) 连通性与延迟探测（按协议栈精确使用纯 v4/v6 探测地址获取出口 IP，并保留具体报错原因）
    probe_errs: list[str] = []
    ip_probe_url = (
        "https://api6.ipify.org" if ip_ver == "6" else "https://api.ipify.org"
    )
    ip_fallback_url = (
        "https://ipv6.icanhazip.com"
        if ip_ver == "6"
        else "https://ipv4.icanhazip.com"
    )
    code_ip, body_ip, ms_ip = curl_fetch(
        ip_probe_url, port, timeout=15, error_out=probe_errs
    )
    if code_ip != 200 or not body_ip.strip():
      code_fb, body_fb, ms_fb = curl_fetch(
          ip_fallback_url, port, timeout=15, error_out=probe_errs
      )
      if code_fb != 200 or not body_fb.strip():
        row["note"] = probe_errs[-1] if probe_errs else "连接失败/不支持该协议栈"
        return row
      row["exit_ip"] = body_fb.strip()
      row["latency_ms"] = round(ms_fb)
    else:
      row["exit_ip"] = body_ip.strip()
      row["latency_ms"] = round(ms_ip)

    row["status"] = "OK"

    # 仅测速模式：完成连通性与延迟探测后直接返回，跳过 IP 属性/风险库/解锁
    if skip_ip_meta:
        return row

    # 2) IP 归属与属性交叉查询（传入已探测到的精确 exit_ip，确保 v4/v6 不串栈）
    target_ip = row["exit_ip"]
    code_w, body_w, _ = curl_fetch(
        f"https://ipwho.is/{target_ip}", port, timeout=10
    )
    if code_w == 200 and body_w.strip().startswith("{"):
      try:
        jw = json.loads(body_w)
        if jw.get("success", True):
          row["country"] = jw.get("country_code") or row["country"]
          row["city"] = jw.get("city") or ""
          conn = jw.get("connection") or {}
          if conn.get("asn"):
            row["asn"] = f"AS{conn['asn']}"
          row["org"] = conn.get("isp") or conn.get("org") or ""
      except json.JSONDecodeError:
        pass

    attr_tags: list[str] = []
    if ip_ver != "6":
      code_a, body_a, _ = curl_fetch(
          f"http://ip-api.com/json/{target_ip}?fields=status,countryCode,city,isp,org,as,mobile,proxy,hosting,query&lang=zh-CN",
          port,
          timeout=10,
      )
      if code_a == 200 and body_a.strip().startswith("{"):
        try:
          ja = json.loads(body_a)
          if ja.get("status") == "success":
            row["country"] = ja.get("countryCode") or row["country"]
            row["city"] = row["city"] or ja.get("city") or ""
            if not row["asn"] and ja.get("as"):
              row["asn"] = str(ja["as"]).split(" ", 1)[0]
            row["org"] = row["org"] or ja.get("isp") or ja.get("org") or ""
            if ja.get("hosting"):
              attr_tags.append("机房")
            elif ja.get("mobile"):
              attr_tags.append("移动")
            else:
              attr_tags.append("住宅/商业")
            if ja.get("proxy"):
              attr_tags.append("代理")
        except json.JSONDecodeError:
          pass

    if not attr_tags:
      code_i, body_i, _ = curl_fetch(
          f"https://ipinfo.io/{target_ip}/json", port, timeout=10
      )
      if code_i == 200 and body_i.strip().startswith("{"):
        try:
          ji = json.loads(body_i)
          row["country"] = row["country"] or ji.get("country") or ""
          row["city"] = row["city"] or ji.get("city") or ""
          org_str = str(ji.get("org") or "")
          if org_str:
            if not row["asn"] and org_str.startswith("AS"):
              row["asn"] = org_str.split(" ", 1)[0]
            row["org"] = row["org"] or org_str
        except json.JSONDecodeError:
          pass

    row["ip_attr"] = "+".join(attr_tags) if attr_tags else "未知"

    # 3) Scamalytics 欺诈分
    if row["exit_ip"]:
      row["scamalytics"] = query_scamalytics(row["exit_ip"], port)

    # 4) 流媒体与 AI 解锁检测
    # 说明：SOCKS5 代理模式下默认域名按节点自身双栈策略出站；仅在 IPv4 或明确单栈时结果最精确
    if check_unlock:
      if ip_ver == "6":
        row["note"] = "解锁按节点默认出口探测"
      row["netflix"] = check_unlock_netflix(port)
      row["disney"] = check_unlock_disney(port)
      row["youtube"] = check_unlock_youtube(port)
      row["chatgpt"] = check_unlock_chatgpt(port)
      row["claude"] = check_unlock_claude(port)
      row["gemini"] = check_unlock_gemini(port)
      row["tiktok"] = check_unlock_tiktok(port)
      row["reddit"] = check_unlock_reddit(port)

    return row


BUILTIN_PROXIES = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"})


def resolve_dialer_dependencies(
    selected: list[dict[str, Any]],
    all_proxies: list[dict[str, Any]],
    all_groups: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """
    递归补全待测节点的链式前置（dialer-proxy）依赖闭包：
    - 支持节点 -> 节点、节点 -> 策略组、策略组 -> 嵌套策略组/节点；
    - 使用 visited 集合防止循环引用导致死循环；
    - 自动剔除策略组里不存在的悬空成员（避免 Mihomo 因无效引用启动失败）；
    - 返回：(runtime_proxies, runtime_groups, warnings)。
    """
    proxy_map: dict[str, dict[str, Any]] = {str(p["name"]): p for p in all_proxies}
    group_map: dict[str, dict[str, Any]] = {str(g["name"]): g for g in all_groups}

    needed_proxy_names: list[str] = []
    needed_proxy_set: set[str] = set()
    needed_group_names: list[str] = []
    needed_group_set: set[str] = set()
    visited_refs: set[str] = set()
    warnings: list[str] = []

    def _visit_proxy(proxy_obj: dict[str, Any]) -> None:
        name = str(proxy_obj["name"])
        if name not in needed_proxy_set:
            needed_proxy_set.add(name)
            needed_proxy_names.append(name)
        dialer = str(proxy_obj.get("dialer-proxy") or "").strip()
        if dialer:
            _visit_ref(dialer, from_name=name)

    def _visit_ref(ref_name: str, from_name: str) -> None:
        if not ref_name or ref_name in BUILTIN_PROXIES:
            return
        if ref_name in visited_refs:
            return
        visited_refs.add(ref_name)

        if ref_name in proxy_map:
            _visit_proxy(proxy_map[ref_name])
            return

        if ref_name in group_map:
            grp = group_map[ref_name]
            if ref_name not in needed_group_set:
                needed_group_set.add(ref_name)
                needed_group_names.append(ref_name)
            if grp.get("use"):
                warnings.append(
                    f"策略组 '{ref_name}' 使用了外部 proxy-providers（use），当前未自动拉取 provider 文件，相关节点可能缺失"
                )
            members = grp.get("proxies")
            if isinstance(members, list):
                for member in members:
                    m_name = str(member).strip()
                    if m_name:
                        _visit_ref(m_name, from_name=ref_name)
            return

        warnings.append(f"'{from_name}' 引用的前置 '{ref_name}' 未在订阅 proxies/proxy-groups 中找到")

    for p in selected:
        _visit_proxy(p)

    # 裁剪策略组中的悬空成员，确保 Mihomo 配置校验可通过
    valid_refs = needed_proxy_set | needed_group_set | BUILTIN_PROXIES
    runtime_groups: list[dict[str, Any]] = []
    for gname in needed_group_names:
        grp = dict(group_map[gname])
        grp.pop("use", None)
        raw_members = grp.get("proxies")
        clean_members = [str(m).strip() for m in raw_members if str(m).strip() in valid_refs] if isinstance(raw_members, list) else []
        if not clean_members:
            warnings.append(f"策略组 '{gname}' 裁剪后无有效成员，已自动跳过（可能导致引用它的节点失败）")
            continue
        grp["proxies"] = clean_members
        runtime_groups.append(grp)

    runtime_proxies = [proxy_map[name] for name in needed_proxy_names]
    return runtime_proxies, runtime_groups, warnings


# ---------- 环境自检与 Mihomo 自动下载 ----------
MIHOMO_RELEASES_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
MIHOMO_RELEASES_PAGE = "https://github.com/MetaCubeX/mihomo/releases/latest"
MIN_VALID_MIHOMO_BYTES = 1 * 1024 * 1024  # 1 MB，防止中断残文件误判正常


def select_mihomo_asset(
    assets: list[dict[str, Any]],
    machine: str = "",
) -> tuple[str, str] | None:
    """
    根据本机 CPU 架构从 GitHub Releases assets 中挑选匹配的 Windows .zip 安装包。
    返回 (asset_name, download_url)，未找到返回 None。
    """
    arch = (machine or platform.machine()).strip().lower()
    zip_assets: list[tuple[str, str]] = []
    for item in assets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        url = str(item.get("browser_download_url") or "").strip()
        if name and url and name.lower().endswith(".zip"):
            zip_assets.append((name, url))

    if not zip_assets:
        return None

    def _pick_first(patterns: list[str]) -> tuple[str, str] | None:
        for pat in patterns:
            rx = re.compile(pat, re.IGNORECASE)
            for name, url in zip_assets:
                if rx.search(name):
                    return (name, url)
        return None

    if "arm64" in arch or "aarch64" in arch:
        return _pick_first([
            r"^mihomo-windows-arm64-v\d+(?:\.\d+)*\.zip$",
            r"windows-arm64(?!.*go\d).*\.zip$",
            r"windows-arm64.*\.zip$",
        ])

    if arch in ("x86", "i386", "i686", "386"):
        return _pick_first([
            r"^mihomo-windows-386-v\d+(?:\.\d+)*\.zip$",
            r"windows-386(?!.*go\d).*\.zip$",
            r"windows-386.*\.zip$",
        ])

    # amd64 / x86_64 及其他 64 位 Windows：优先 compatible，其次标准 amd64（避开 v1/v2/v3）
    return _pick_first([
        r"^mihomo-windows-amd64-compatible-v\d+(?:\.\d+)*\.zip$",
        r"^mihomo-windows-amd64-v\d+(?:\.\d+)*\.zip$",
        r"windows-amd64-compatible(?!.*go\d).*\.zip$",
        r"windows-amd64(?!.*-(?:v[123]|go\d)).*\.zip$",
        r"windows-amd64.*\.zip$",
    ])


def get_mihomo_version(mihomo_path: Path) -> str:
    """调用 mihomo.exe -v 提取首行版本号（如 v1.19.36），失败返回空字符串。"""
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        proc = subprocess.run(
            [str(mihomo_path), "-v"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""

    if proc.returncode != 0:
        return ""
    output_lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if not output_lines:
        return ""
    first_line = output_lines[0]
    m_ver = re.search(r"\b(v\d+\.\d+[^\s]*)", first_line)
    if m_ver:
        return m_ver.group(1)
    m_num = re.search(r"\b(\d+\.\d+\.\d+[^\s]*)", first_line)
    return m_num.group(1) if m_num else first_line


def is_valid_mihomo_binary(mihomo_path: Path) -> tuple[bool, str]:
    """校验 mihomo.exe 是否存在、体积完整且可正常执行 -v。"""
    if not mihomo_path.exists():
        return (False, "文件不存在")
    if not mihomo_path.is_file():
        return (False, "路径不是普通文件")
    try:
        file_size = mihomo_path.stat().st_size
    except OSError as exc:
        return (False, f"无法读取文件信息: {exc}")
    if file_size < MIN_VALID_MIHOMO_BYTES:
        return (False, "文件不完整或已损坏")
    ver = get_mihomo_version(mihomo_path)
    if not ver:
        return (False, "文件无法正常执行")
    return (True, ver)


def download_mihomo_binary(
    target_path: Path,
    proxy_url: str = "",
    timeout_s: int = 45,
) -> tuple[bool, str]:
    """
    仅从官方 MetaCubeX/mihomo GitHub Releases 下载并校验 Windows 内核：
    - 支持显式传入 proxy_url 或自动沿用系统环境变量代理；
    - 严禁 extractall，仅提取单个 .exe 条目到临时文件后原子替换；
    - 完成后立即校验体积与 -v 可执行性，异常时自动清理临时残文件。
    """
    clean_proxy = (proxy_url or "").strip()
    handlers: list[urllib.request.BaseHandler] = []
    if clean_proxy:
        handlers.append(urllib.request.ProxyHandler({"http": clean_proxy, "https": clean_proxy}))
    opener = urllib.request.build_opener(*handlers)

    tmp_zip = target_path.with_suffix(".zip.tmp")
    tmp_exe = target_path.with_suffix(".exe.tmp")
    progress_started = False

    try:
        # Step 1：查询官方 Releases API
        api_req = urllib.request.Request(
            MIHOMO_RELEASES_API,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": "ip-batch-check",
            },
        )
        with opener.open(api_req, timeout=timeout_s) as resp:
            release_data = json.loads(resp.read().decode("utf-8", errors="replace"))

        tag_name = str(release_data.get("tag_name") or "").strip()
        assets = release_data.get("assets")
        if not isinstance(assets, list):
            return (False, "官方 Releases 返回格式异常，缺少 assets 列表")

        picked = select_mihomo_asset(assets)
        if picked is None:
            return (False, f"未在官方 Releases 中找到适配当前架构（{platform.machine()}）的 Windows 安装包")
        asset_name, download_url = picked

        # Step 2：分块下载至同目录临时 zip 文件
        target_path.parent.mkdir(parents=True, exist_ok=True)
        dl_req = urllib.request.Request(
            download_url,
            headers={"User-Agent": "ip-batch-check"},
        )
        with opener.open(dl_req, timeout=timeout_s) as resp, tmp_zip.open("wb") as out_f:
            content_len_raw = resp.headers.get("Content-Length") or ""
            total_bytes = int(content_len_raw) if content_len_raw.isdigit() else 0
            downloaded = 0
            chunk_size = 128 * 1024  # 128 KB 分块
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                out_f.write(chunk)
                downloaded += len(chunk)
                dl_mb = downloaded / (1024 * 1024)
                if total_bytes > 0:
                    pct = min(100.0, downloaded * 100.0 / total_bytes)
                    total_mb = total_bytes / (1024 * 1024)
                    print(
                        f"\r  下载进度: {pct:5.1f}% ({dl_mb:.1f} / {total_mb:.1f} MB)",
                        end="",
                        flush=True,
                    )
                else:
                    print(f"\r  下载进度: 已下载 {dl_mb:.1f} MB", end="", flush=True)
                progress_started = True
        if progress_started:
            print()
            progress_started = False

        # Step 3：防 Zip-Slip 安全解压单个 .exe 条目并原子落位
        with zipfile.ZipFile(tmp_zip, "r") as zf:
            exe_candidates = [
                info
                for info in zf.infolist()
                if not info.is_dir() and Path(info.filename).name.lower().endswith(".exe")
            ]
            if not exe_candidates:
                return (False, "下载的压缩包中未找到 .exe 可执行文件")
            # 若存在多个 exe，优先选择文件名含 mihomo 的主程序
            exe_info = next(
                (info for info in exe_candidates if "mihomo" in Path(info.filename).name.lower()),
                exe_candidates[0],
            )
            with zf.open(exe_info, "r") as src_f, tmp_exe.open("wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)

        if tmp_exe.stat().st_size < MIN_VALID_MIHOMO_BYTES:
            return (False, "解压后的 mihomo.exe 体积异常（不完整或已损坏）")

        os.replace(tmp_exe, target_path)
        valid_ok, valid_info = is_valid_mihomo_binary(target_path)
        if not valid_ok:
            for p in (tmp_exe, target_path):
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass
            return (False, f"下载的 mihomo.exe 校验失败（{valid_info}）")

        label_tag = tag_name or valid_info
        return (True, f"已自动下载并就绪 ({label_tag}, {asset_name})")
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            return (False, "GitHub 接口返回 403（可能触发限流或网络受限）")
        return (False, f"HTTP 请求失败（状态码 {exc.code}）")
    except urllib.error.URLError as exc:
        return (False, f"网络连接失败（{exc.reason}）")
    except TimeoutError:
        return (False, f"下载超时（超过 {timeout_s} 秒）")
    except zipfile.BadZipFile:
        return (False, "下载的压缩包已损坏，无法解压")
    except json.JSONDecodeError:
        return (False, "官方 Releases 元数据解析失败")
    except OSError as exc:
        return (False, f"文件读写失败（{exc}）")
    except Exception as exc:
        return (False, f"下载异常（{exc}）")
    finally:
        if progress_started:
            print()
        # Step 4：清理临时残文件
        for tmp_file in (tmp_zip, tmp_exe):
            try:
                tmp_file.unlink(missing_ok=True)
            except OSError:
                pass


def print_mihomo_manual_guide(target_path: Path) -> None:
    """打印清晰中文手动下载与放置 mihomo.exe 的指引。"""
    arch = platform.machine().strip().lower()
    if "arm64" in arch or "aarch64" in arch:
        rec_pkg = "mihomo-windows-arm64-v*.zip"
    elif arch in ("x86", "i386", "i686", "386"):
        rec_pkg = "mihomo-windows-386-v*.zip"
    else:
        rec_pkg = "mihomo-windows-amd64-compatible-v*.zip"

    print("\n=== 手动准备 mihomo.exe 指引 ===")
    print(f"  1. 打开官方发布页：{MIHOMO_RELEASES_PAGE}")
    print(f"  2. 根据当前系统架构（{platform.machine() or 'amd64'}）推荐下载：{rec_pkg}")
    print(f"  3. 解压后将主程序重命名为 mihomo.exe，并放入：{target_path}")
    print('  4. 或在命令行通过 --mihomo "路径\\mihomo.exe" 指定已有内核。')


def check_and_prepare_environment(
    mihomo_path: Path,
    output_dir: Path,
    interactive: bool = False,
    proxy_url: str = "",
    check_mihomo: bool = True,
    verbose: bool = True,
) -> bool:
    """
    统一启动环境自检面板：
    - 校验 Python / PyYAML / curl.exe / 输出目录；
    - 按需校验 mihomo.exe，缺失或损坏时自动从官方 Releases 下载补全（交互模式支持失败后输入代理重试）。
    """
    if verbose:
        print("=== 启动环境自检 ===")
        py_ver = platform.python_version()
        yaml_ver = getattr(yaml, "__version__", "已安装")
        print(f"[OK] Python {py_ver} / PyYAML {yaml_ver}")

    curl_found = shutil.which(DEFAULT_CURL_BIN)
    if not curl_found:
        print(f"[ERROR] 未检测到 {DEFAULT_CURL_BIN}，请确认系统自带 curl 可用且已加入 PATH。", file=sys.stderr)
        return False
    if verbose:
        print(f"[OK] {DEFAULT_CURL_BIN}: {curl_found}")

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[ERROR] 输出目录不可用（{output_dir}）：{exc}", file=sys.stderr)
        return False
    if verbose:
        print(f"[OK] 输出目录: {output_dir}")

    if check_mihomo:
        valid_ok, info = is_valid_mihomo_binary(mihomo_path)
        if valid_ok:
            if verbose:
                print(f"[OK] mihomo.exe: {mihomo_path} ({info})")
        else:
            print(
                f"[提示] 未检测到可用的 mihomo.exe（原因：{info}），"
                "准备从 MetaCubeX/mihomo 官方 Releases 自动下载..."
            )
            dl_ok, dl_msg = download_mihomo_binary(mihomo_path, proxy_url=proxy_url)
            if not dl_ok and interactive:
                retry_proxy = input(
                    f"自动下载失败（{dl_msg}），如需通过代理重试请输入代理地址（如 http://127.0.0.1:7890，留空跳过）: "
                ).strip()
                if retry_proxy:
                    dl_ok, dl_msg = download_mihomo_binary(mihomo_path, proxy_url=retry_proxy)
            if dl_ok:
                print(f"[OK] {dl_msg}")
            else:
                print(f"[ERROR] 自动下载 mihomo.exe 失败：{dl_msg}", file=sys.stderr)
                print_mihomo_manual_guide(mihomo_path)
                return False

    if verbose:
        print()
    return True


# ---------- Mihomo 单实例多端口生命周期管理 ----------
def wait_port_ready(
    port: int, proc: subprocess.Popen[bytes], timeout_s: float = 15.0
) -> bool:
  """轮询等待 Mihomo 本地监听端口就绪，若进程提前退出则立即返回失败。"""
  deadline = time.time() + timeout_s
  while time.time() < deadline:
    if proc.poll() is not None:
      return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
      sock.settimeout(0.5)
      try:
        sock.connect(("127.0.0.1", port))
        return True
      except OSError:
        time.sleep(0.25)
  return False


def build_mihomo_config(
    proxies: list[dict[str, Any]],
    ports: list[int],
    enable_ipv6: bool,
    extra_proxies: list[dict[str, Any]] | None = None,
    proxy_groups: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    生成隔离的临时 Mihomo 配置：
    - 仅给待测节点（proxies）分配 127.0.0.1 mixed listener；
    - extra_proxies 与 proxy_groups 用于补全链式前置（dialer-proxy）依赖。
    """
    listeners = [
        {
            "name": f"chk-{i}",
            "type": "mixed",
            "port": port,
            "listen": "127.0.0.1",
            "proxy": proxy["name"],
        }
        for i, (proxy, port) in enumerate(zip(proxies, ports), start=1)
    ]
    all_runtime_proxies: list[dict[str, Any]] = list(proxies)
    seen_names = {str(p["name"]) for p in all_runtime_proxies}
    for ep in extra_proxies or []:
        if str(ep["name"]) not in seen_names:
            seen_names.add(str(ep["name"]))
            all_runtime_proxies.append(ep)

    cfg: dict[str, Any] = {
        "mixed-port": 0,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": enable_ipv6,
        "dns": {
            "enable": True,
            "ipv6": enable_ipv6,
            # 使用国内可达 DNS 解析代理节点入口域名，避免 1.1.1.1 DoH 在直连环境超时
            "default-nameserver": ["223.5.5.5", "119.29.29.29", "system"],
            "proxy-server-nameserver": ["https://223.5.5.5/dns-query", "223.5.5.5", "119.29.29.29", "system"],
            "nameserver": ["https://223.5.5.5/dns-query", "https://dns.alidns.com/dns-query", "system"],
        },
        "proxies": all_runtime_proxies,
        "listeners": listeners,
        # 未经过 listener 绑定的任何兜底流量全部拒绝，确保绝不泄漏直连
        "rules": ["MATCH,REJECT"],
    }
    if proxy_groups:
        cfg["proxy-groups"] = proxy_groups
    return cfg


def display_width(text: str) -> int:
  """估算终端字符显示宽度（CJK 宽字符计 2，ASCII 计 1）。"""
  width = 0
  for ch in text:
    width += 2 if ord(ch) > 127 else 1
  return width


def pad_display(text: str, target_width: int, align_right: bool = False) -> str:
  """按显示宽度补空格对齐，解决 Windows 终端中文列错位。"""
  w = display_width(text)
  if w >= target_width:
    return text
  spaces = " " * (target_width - w)
  return (spaces + text) if align_right else (text + spaces)


# ---------- 多格式报告导出 ----------
def print_console_table(
    results: list[dict[str, Any]],
    show_speed: bool = False,
    speed_only: bool = False,
) -> None:
    """在终端输出按中文显示宽度对齐的紧凑汇总表（可选测速列与 Top 3 排行）。"""
    has_speed = bool(show_speed or any(r.get("speed_status", "-") != "-" for r in results))
    print("\n=== 检测结果汇总 ===")
    if speed_only:
        cols = [
            ("#", 3, True),
            ("节点", 24, False),
            ("协议", 9, False),
            ("栈", 4, False),
            ("状态", 4, False),
            ("延迟", 7, True),
            ("出口IP", 22, False),
            ("下行速度", 28, False),
            ("下载量/耗时", 14, False),
            ("测速源", 7, False),
        ]
    else:
        cols = [
            ("#", 3, True),
            ("节点", 24, False),
            ("协议", 9, False),
            ("栈", 4, False),
            ("状态", 4, False),
            ("延迟", 7, True),
            ("出口IP", 22, False),
            ("归属", 5, False),
            ("属性", 12, False),
            ("风险分", 8, False),
            ("GPT", 10, False),
            ("NF", 10, False),
        ]
        if has_speed:
            cols.extend([
                ("下行速度", 28, False),
                ("下载量/耗时", 14, False),
                ("测速源", 7, False),
            ])

    header = "  ".join(pad_display(name, w, r) for name, w, r in cols)
    print(header)
    print("-" * display_width(header))
    for r in results:
        lat = f"{r['latency_ms']}ms" if r["latency_ms"] is not None else "-"
        ip_disp = r["exit_ip"] or r["note"] or "-"
        name_disp = r["name"][:20]
        if speed_only:
            vals = [
                str(r["index"]),
                name_disp,
                r["type"],
                r["stack"],
                r["status"],
                lat,
                ip_disp,
                format_speed_text(r),
                format_speed_detail(r),
                r.get("speed_source") or "-",
            ]
        else:
            vals = [
                str(r["index"]),
                name_disp,
                r["type"],
                r["stack"],
                r["status"],
                lat,
                ip_disp,
                r["country"] or "-",
                r["ip_attr"] or "-",
                r["scamalytics"],
                r["chatgpt"],
                r["netflix"],
            ]
            if has_speed:
                vals.extend([
                    format_speed_text(r),
                    format_speed_detail(r),
                    r.get("speed_source") or "-",
                ])
        print("  ".join(pad_display(v, w, ra) for v, (_, w, ra) in zip(vals, cols)))

    # 基于聚合榜单按顺序输出综合推荐、流媒体推荐、极速推荐、低延迟推荐与质量评估
    rankings = compute_rankings(results)
    top_speed = rankings["top_speed"]
    top_quality = rankings["top_quality"]
    top_stream = rankings["top_stream"]
    top_latency = rankings["top_latency"]
    recommended = rankings["recommended"]

    if recommended is not None:
        q_txt = f"{recommended['quality_score']:.1f} 分" if recommended.get("quality_score") is not None else "-"
        spd_txt = format_speed_text(recommended)
        lat_txt = f"{round(recommended['latency_ms'])}ms" if recommended.get("latency_ms") is not None else "-"
        ov_txt = f"{recommended['overall_score']:.1f}" if recommended.get("overall_score") is not None else "-"
        print("\n--- 综合推荐 ---")
        print(
            f"  ★ #{recommended['index']} {recommended['name']} | 综合分 {ov_txt} | "
            f"质量 {q_txt} | 速度 {spd_txt} | 延迟 {lat_txt}"
        )
        print(f"    推荐理由：{rankings['rec_reason']}")

    if top_stream:
        print(f"\n--- 流媒体推荐 Top {len(top_stream)} ---")
        for rank, item in enumerate(top_stream, start=1):
            st_tag = (
                f"全绿 {item['stream_unlocked_count']}/5"
                if item.get("is_stream_all_green")
                else f"{item['stream_unlocked_count']}/5"
            )
            spd_txt = format_speed_text(item)
            print(
                f"  {rank}. #{item['index']} {item['name']} -> {st_tag} | "
                f"综合 {item['stream_score']:.1f} | 速度 {spd_txt}"
            )

    if top_speed:
        print(f"\n--- 极速推荐 Top {len(top_speed)}（不看流媒体） ---")
        for rank, item in enumerate(top_speed, start=1):
            print(
                f"  {rank}. #{item['index']} {item['name']} -> {format_speed_text(item)} "
                f"({format_speed_detail(item)}, {item.get('speed_source') or '-'})"
            )

    if top_latency:
        print(f"\n--- 低延迟推荐 Top {len(top_latency)} ---")
        for rank, item in enumerate(top_latency, start=1):
            lat_txt = f"{round(item['latency_ms'])}ms" if item.get("latency_ms") is not None else "-"
            spd_txt = format_speed_text(item)
            q_txt = f"{item['quality_score']:.1f}分" if item.get("quality_score") is not None else "-"
            print(
                f"  {rank}. #{item['index']} {item['name']} -> {lat_txt} | "
                f"综合 {item['latency_score']:.1f} | 速度 {spd_txt} | 质量 {q_txt}"
            )

    if top_quality:
        print(f"\n--- 质量评估 Top {len(top_quality)} ---")
        for rank, item in enumerate(top_quality, start=1):
            print(
                f"  {rank}. #{item['index']} {item['name']} -> {item['quality_score']:.1f} 分 "
                f"({item.get('ip_attr') or '-'} · 风险 {item.get('scamalytics') or 'N/A'} · "
                f"解锁 {item['unlocked_count']}/8)"
            )


def render_unlock_pill(short_label: str, full_name: str, raw_value: str) -> str:
    """将单个平台解锁结果渲染为紧凑迷你胶囊，完整原文写入 title 供悬停查看。"""
    val = str(raw_value or "").strip()
    if "屏蔽" in val:
        cls, mark = "pill-block", "✗"
    elif "全解锁" in val:
        cls, mark = "pill-ok", "全"
    elif "仅自制" in val:
        cls, mark = "pill-warn", "自"
    elif "仅APP" in val:
        cls, mark = "pill-warn", "A"
    elif "解锁" in val:
        cls, mark = "pill-ok", "✓"
    elif "无会员" in val:
        cls, mark = "pill-warn", "无"
    elif any(k in val for k in ("超时", "HTTP", "跳转")):
        cls, mark = "pill-block", "!"
    else:
        cls, mark = "pill-na", "-"

    title_val = val if val else "-"
    title_text = html.escape(f"{full_name}: {title_val}", quote=True)
    pill_text = html.escape(f"{short_label} {mark}")
    return f"<span class='pill {cls}' title='{title_text}'>{pill_text}</span>"


def _build_node_search_text(
    row: dict[str, Any],
    idx: int,
    badge_labels: list[str],
    speed_text: str,
) -> str:
    """汇总节点全部可检索字段（含 8 项解锁平台名与完整原文），供包含/排除筛选精准匹配。"""
    parts: list[str] = [
        str(idx),
        str(row.get("name") or ""),
        str(row.get("type") or ""),
        str(row.get("stack") or ""),
        str(row.get("status") or ""),
        str(row.get("exit_ip") or ""),
        str(row.get("country") or ""),
        str(row.get("city") or ""),
        str(row.get("asn") or ""),
        str(row.get("org") or ""),
        str(row.get("ip_attr") or ""),
        str(row.get("scamalytics") or ""),
        f"chatgpt {row.get('chatgpt') or '-'}",
        f"claude {row.get('claude') or '-'}",
        f"gemini {row.get('gemini') or '-'}",
        f"netflix {row.get('netflix') or '-'}",
        f"disney+ {row.get('disney') or '-'}",
        f"youtube {row.get('youtube') or '-'}",
        f"tiktok {row.get('tiktok') or '-'}",
        f"reddit {row.get('reddit') or '-'}",
        str(row.get("speed_status") or ""),
        str(row.get("speed_source") or ""),
        str(row.get("speed_note") or ""),
        speed_text,
        " ".join(badge_labels),
        str(row.get("note") or ""),
    ]
    return " ".join(p.strip() for p in parts if p and p.strip()).lower()


def save_reports(
    results: list[dict[str, Any]],
    output_dir: Path,
    source_label: str,
    show_speed: bool = False,
) -> dict[str, Path]:
    """导出 CSV(UTF-8 BOM) 与支持双视图/排除筛选/抽屉详情的 HTML 报告。"""
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = f"ip-check-{ts}"
    has_speed = bool(show_speed or any(r.get("speed_status", "-") != "-" for r in results))

    rankings = compute_rankings(results)
    top_speed = rankings["top_speed"]
    top_quality = rankings["top_quality"]
    top_stream = rankings["top_stream"]
    top_latency = rankings["top_latency"]
    recommended = rankings["recommended"]
    rec_mode = rankings["rec_mode"]
    latency_mode = rankings["latency_mode"]
    badges_by_key: dict[tuple[int, str], list[tuple[str, str]]] = rankings["badges_by_key"]
    row_quality_map: dict[tuple[int, str], float] = rankings["row_quality_map"]
    row_overall_map: dict[tuple[int, str], float] = rankings["row_overall_map"]

    has_quality = bool(row_quality_map)
    has_overall = bool(row_overall_map)
    has_score_col = has_quality or has_overall
    is_speed_only_report = has_speed and not has_quality
    speed_only_notice = (
        "本次为【仅测速模式】，未检测归属/风险分/解锁；如需完整质量评估请选择运行模式 [2]（命令行 --speed）"
    )

    # 生成补充了每条栈独立评分与徽章的导出行副本，双栈绝不串味
    enriched_results: list[dict[str, Any]] = []
    for r in results:
        idx = int(r["index"])
        stack = str(r.get("stack") or "")
        skey = (idx, stack)
        is_row_ok = r.get("status") == "OK"
        badge_labels = [lbl for _, lbl in badges_by_key.get(skey, [])] if is_row_ok else []
        enriched = dict(r)
        enriched["quality_score"] = row_quality_map.get(skey) if is_row_ok else None
        enriched["overall_score"] = row_overall_map.get(skey) if is_row_ok else None
        enriched["badges"] = badge_labels
        enriched_results.append(enriched)
    featured_count = sum(1 for r in enriched_results if r.get("status") == "OK" and r.get("badges"))

    csv_path = output_dir / f"{stem}.csv"
    html_path = output_dir / f"{stem}.html"

    # 1) CSV（UTF-8 with BOM，Excel 直接打开中文不乱码）
    fields = [
        "index", "name", "type", "stack", "status", "latency_ms", "exit_ip", "country", "city",
        "asn", "org", "ip_attr", "scamalytics", "chatgpt", "claude", "gemini",
        "netflix", "disney", "youtube", "tiktok", "reddit", "note",
        "speed_status", "speed_mbps", "speed_mbs", "speed_downloaded_mb",
        "speed_ttfb_ms", "speed_duration_s", "speed_source", "speed_note",
        "quality_score", "overall_score", "badges",
    ]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for r in enriched_results:
            out_row = {k: ("" if r.get(k) is None else r.get(k, "")) for k in fields}
            out_row["badges"] = "/".join(r.get("badges") or [])
            writer.writerow(out_row)

    # 2) 独立单文件 UTF-8 HTML 报告（紧凑总览 + 宽表明细双视图，支持包含/排除联合筛选与详情抽屉）
    compact_rows_html: list[str] = []
    wide_rows_html: list[str] = []
    rec_key = (recommended["index"], recommended["stack"]) if recommended is not None else None
    ai_platforms = (("GPT", "ChatGPT", "chatgpt"), ("CL", "Claude", "claude"), ("GM", "Gemini", "gemini"))
    media_platforms = (
        ("NF", "Netflix", "netflix"),
        ("DP", "Disney+", "disney"),
        ("YT", "YouTube", "youtube"),
        ("TT", "TikTok", "tiktok"),
        ("RD", "Reddit", "reddit"),
    )
    all_platforms = ai_platforms + media_platforms
    compact_col_count = 6 + (1 if has_score_col else 0) + (1 if has_speed else 0)

    for seq, r in enumerate(enriched_results):
        idx = int(r["index"])
        stack = str(r.get("stack") or "")
        skey = (idx, stack)
        row_key = str(seq)
        is_row_ok = r["status"] == "OK"
        badge_cls = "ok" if is_row_ok else "fail"
        item_badges = badges_by_key.get(skey, []) if is_row_ok else []
        badge_labels = r.get("badges") or []
        is_featured = is_row_ok and bool(item_badges)
        tr_classes = [badge_cls]
        if is_row_ok and rec_key is not None and skey == rec_key:
            tr_classes.append("is-rec")
        elif is_featured:
            tr_classes.append("is-featured")

        badges_html = ""
        if item_badges:
            spans = [
                f"<span class='badge badge-{css_key}'>{html.escape(label)}</span>"
                for css_key, label in item_badges
            ]
            badges_html = f"<span class='badges'>{''.join(spans)}</span>"

        speed_text = format_speed_text(r)
        speed_detail = format_speed_detail(r)
        search_attr = html.escape(_build_node_search_text(r, idx, badge_labels, speed_text), quote=True)
        common_attrs = (
            f"data-idx='{idx}' data-row-key='{row_key}' data-status='{badge_cls}' "
            f"data-featured='{'1' if is_featured else '0'}' data-search='{search_attr}'"
        )

        q_val = r["quality_score"]
        o_val = r["overall_score"]
        lat_val = r["latency_ms"]
        lat_disp = f"{lat_val} ms" if lat_val is not None else "-"
        lat_sort = "" if lat_val is None else str(lat_val)
        loc_parts = [str(r.get("country") or "").strip(), str(r.get("city") or "").strip()]
        country_city = " ".join(p for p in loc_parts if p)
        asn_txt = str(r.get("asn") or "").strip()
        loc_full = html.escape(f"{country_city} {asn_txt}".strip() or "-")
        ip_raw = r["exit_ip"] or r["note"] or "-"
        ip_text = html.escape(ip_raw)
        ip_attr_text = html.escape(str(r.get("ip_attr") or "").strip() or "-")
        scam_text = html.escape(str(r.get("scamalytics") or "").strip() or "-")

        # --- 宽表明细行（保持原有全部平铺列，冻结前两列） ---
        wide_score_cells = ""
        if has_quality:
            q_sort = "" if q_val is None else str(q_val)
            q_disp = f"{q_val:.1f}" if q_val is not None else "-"
            wide_score_cells += f"<td class='num' data-sort='{q_sort}'>{q_disp}</td>"
        if has_overall:
            o_sort = "" if o_val is None else str(o_val)
            o_disp = f"{o_val:.1f}" if o_val is not None else "-"
            wide_score_cells += f"<td class='num' data-sort='{o_sort}'>{o_disp}</td>"

        wide_speed_cells = ""
        if has_speed:
            spd_sort = "" if r.get("speed_mbps") is None else str(r["speed_mbps"])
            dl_sort = "" if r.get("speed_downloaded_mb") is None else str(r["speed_downloaded_mb"])
            wide_speed_cells = (
                f"<td data-sort='{spd_sort}'>{html.escape(speed_text)}</td>"
                f"<td data-sort='{dl_sort}'>{html.escape(speed_detail)}</td>"
                f"<td>{html.escape(r.get('speed_source') or '-')}</td>"
                f"<td>{html.escape(r.get('speed_note') or '-')}</td>"
            )

        wide_rows_html.append(
            f"<tr class='{' '.join(tr_classes)}' {common_attrs}>"
            f"<td class='sticky-col-1 num' data-sort='{idx}'>{idx}</td>"
            f"<td class='sticky-col-2 name' title='{html.escape(r['name'], quote=True)}'>{html.escape(r['name'])}{badges_html}</td>"
            f"<td>{html.escape(r['type'])}</td>"
            f"<td>{html.escape(r['stack'])}</td>"
            f"{wide_score_cells}"
            f"<td data-sort='{lat_sort}'>{lat_disp}</td>"
            f"<td class='mono'>{ip_text}</td>"
            f"<td>{loc_full}</td>"
            f"<td>{ip_attr_text}</td>"
            f"<td>{scam_text}</td>"
            f"<td>{html.escape(r['chatgpt'])}</td>"
            f"<td>{html.escape(r['claude'])}</td>"
            f"<td>{html.escape(r['gemini'])}</td>"
            f"<td>{html.escape(r['netflix'])}</td>"
            f"<td>{html.escape(r['disney'])}</td>"
            f"<td>{html.escape(r['youtube'])}</td>"
            f"<td>{html.escape(r['tiktok'])}</td>"
            f"<td>{html.escape(r['reddit'])}</td>"
            f"{wide_speed_cells}"
            f"</tr>"
        )

        # --- 紧凑总览主行 + 默认隐藏详情抽屉行 ---
        compact_score_cell = ""
        if has_score_col:
            if has_overall:
                c_sort = "" if o_val is None else str(o_val)
                c_main = f"综合 {o_val:.1f}" if o_val is not None else "综合 -"
                c_sub = (
                    f"质量 {q_val:.1f}"
                    if (has_quality and q_val is not None)
                    else "-"
                )
            else:
                c_sort = "" if q_val is None else str(q_val)
                c_main = f"质量 {q_val:.1f}" if q_val is not None else "质量 -"
                c_sub = "-"
            compact_score_cell = (
                f"<td class='cell-score' data-sort='{c_sort}'>"
                f"<div class='cell-main num'>{c_main}</div>"
                f"<div class='cell-sub'>{c_sub}</div>"
                f"</td>"
            )

        exit_sub_parts = [p for p in (lat_disp if lat_val is not None else "", country_city, asn_txt) if p]
        exit_sub = html.escape(" · ".join(exit_sub_parts) if exit_sub_parts else "-")
        exit_main_cls = "cell-main mono exit-ip" if badge_cls == "ok" else "cell-main fail-reason"

        # 解锁两行迷你胶囊；若 8 项全部为空或 '-' 则显示简洁灰字
        has_any_unlock = any(str(r.get(k) or "").strip() not in ("", "-") for _, _, k in all_platforms)
        if has_any_unlock:
            ai_pills = "".join(render_unlock_pill(s, f, str(r.get(k) or "-")) for s, f, k in ai_platforms)
            media_pills = "".join(render_unlock_pill(s, f, str(r.get(k) or "-")) for s, f, k in media_platforms)
            unlock_cell_html = (
                f"<div class='unlock-stack'>"
                f"<div class='unlock-line'>{ai_pills}</div>"
                f"<div class='unlock-line'>{media_pills}</div>"
                f"</div>"
            )
        else:
            unlock_cell_html = "<span class='unlock-empty'>未检测</span>"

        compact_speed_cell = ""
        if has_speed:
            spd_status = str(r.get("speed_status") or "-")
            spd_sort = "" if r.get("speed_mbps") is None else str(r["speed_mbps"])
            if spd_status in ("OK", "PARTIAL") and r.get("speed_mbps") is not None:
                partial_tag = "<span class='spd-tag'>[满时]</span>" if spd_status == "PARTIAL" else ""
                spd_main_html = f"<strong>{r['speed_mbps']:.1f} Mbps</strong>{partial_tag}"
                spd_sub_parts: list[str] = []
                if r.get("speed_mbs") is not None:
                    spd_sub_parts.append(f"{r['speed_mbs']:.1f} MB/s")
                if speed_detail != "-":
                    spd_sub_parts.append(speed_detail)
                if r.get("speed_source"):
                    spd_sub_parts.append(str(r["speed_source"]))
                spd_sub_html = html.escape(" · ".join(spd_sub_parts) if spd_sub_parts else "-")
            elif spd_status == "SKIP":
                spd_main_html = f"<span class='spd-muted'>{html.escape(str(r.get('speed_note') or '跳过'))}</span>"
                spd_sub_html = "-"
            elif spd_status == "FAIL":
                spd_main_html = f"<span class='spd-fail'>失败({html.escape(str(r.get('speed_note') or '-'))})</span>"
                spd_sub_html = html.escape(str(r.get("speed_source") or "-"))
            else:
                spd_main_html = "<span class='spd-muted'>-</span>"
                spd_sub_html = "-"
            compact_speed_cell = (
                f"<td class='cell-speed' data-sort='{spd_sort}'>"
                f"<div class='cell-main num'>{spd_main_html}</div>"
                f"<div class='cell-sub'>{spd_sub_html}</div>"
                f"</td>"
            )

        compact_rows_html.append(
            f"<tr class='node-row {' '.join(tr_classes)}' {common_attrs}>"
            f"<td class='col-idx num' data-sort='{idx}'>{idx}</td>"
            f"<td class='col-node'>"
            f"<div class='cell-main node-title'>{html.escape(r['name'])}{badges_html}</div>"
            f"<div class='cell-sub'>{html.escape(r['type'])} · {html.escape(r['stack'])}</div>"
            f"</td>"
            f"{compact_score_cell}"
            f"<td class='col-exit' data-sort='{lat_sort}'>"
            f"<div class='{exit_main_cls}'>{ip_text}</div>"
            f"<div class='cell-sub'>{exit_sub}</div>"
            f"</td>"
            f"<td class='col-attr'>"
            f"<div class='cell-main'>{ip_attr_text}</div>"
            f"<div class='cell-sub'>Scam {scam_text}</div>"
            f"</td>"
            f"<td class='col-unlock'>{unlock_cell_html}</td>"
            f"{compact_speed_cell}"
            f"<td class='col-action'>"
            f"<button type='button' class='detail-btn' aria-expanded='false' "
            f"onclick=\"toggleDetail('{row_key}', this)\">详情</button>"
            f"</td>"
            f"</tr>"
        )

        # 详情抽屉网格内容：展示全部原始字段
        org_text = html.escape(str(r.get("org") or "").strip() or "-")
        exit_ip_raw = html.escape(str(r.get("exit_ip") or "").strip() or "-")
        note_text = html.escape(str(r.get("note") or "").strip() or "-")
        badges_detail = html.escape(" / ".join(badge_labels)) if badge_labels else "-"
        unlock_detail_items = "".join(
            f"<div class='unlock-kv'>"
            f"<span class='uk-name'>{html.escape(full_name)}</span>"
            f"<span class='uk-val'>{html.escape(str(r.get(k) or '-'))}</span>"
            f"</div>"
            for _, full_name, k in all_platforms
        )
        speed_detail_block = ""
        if has_speed:
            ttfb_disp = f"{r['speed_ttfb_ms']} ms" if r.get("speed_ttfb_ms") is not None else "-"
            dl_mb_disp = f"{r['speed_downloaded_mb']:.2f} MB" if r.get("speed_downloaded_mb") is not None else "-"
            dur_disp = f"{r['speed_duration_s']:.2f} s" if r.get("speed_duration_s") is not None else "-"
            spd_src_disp = html.escape(str(r.get("speed_source") or "-"))
            spd_note_disp = html.escape(str(r.get("speed_note") or "-"))
            speed_detail_block = (
                f"<div class='detail-group'>"
                f"<div class='detail-group-title'>测速明细</div>"
                f"<div class='detail-kv'><span>状态/速率</span><span>{html.escape(str(r.get('speed_status') or '-'))} · {html.escape(speed_text)}</span></div>"
                f"<div class='detail-kv'><span>TTFB</span><span class='mono'>{ttfb_disp}</span></div>"
                f"<div class='detail-kv'><span>下载量/耗时</span><span class='mono'>{dl_mb_disp} / {dur_disp}</span></div>"
                f"<div class='detail-kv'><span>测速源</span><span>{spd_src_disp}</span></div>"
                f"<div class='detail-kv'><span>测速备注</span><span>{spd_note_disp}</span></div>"
                f"</div>"
            )

        compact_rows_html.append(
            f"<tr class='detail-row {badge_cls}' data-detail-for='{row_key}' hidden>"
            f"<td colspan='{compact_col_count}'>"
            f"<div class='detail-panel'>"
            f"<div class='detail-group'>"
            f"<div class='detail-group-title'>出口与归属</div>"
            f"<div class='detail-kv'><span>出口 IP</span><span class='mono'>{exit_ip_raw}</span></div>"
            f"<div class='detail-kv'><span>地区 / ASN</span><span>{loc_full}</span></div>"
            f"<div class='detail-kv'><span>组织 / ISP</span><span>{org_text}</span></div>"
            f"<div class='detail-kv'><span>属性 / 风险</span><span>{ip_attr_text} · Scamalytics {scam_text}</span></div>"
            f"<div class='detail-kv'><span>延迟 / 协议</span><span>{html.escape(lat_disp)} · {html.escape(r['type'])} / {html.escape(r['stack'])}</span></div>"
            f"</div>"
            f"<div class='detail-group detail-group-unlock'>"
            f"<div class='detail-group-title'>8 项解锁完整原文</div>"
            f"<div class='unlock-grid'>{unlock_detail_items}</div>"
            f"</div>"
            f"{speed_detail_block}"
            f"<div class='detail-group'>"
            f"<div class='detail-group-title'>状态与备注</div>"
            f"<div class='detail-kv'><span>检测状态</span><span>{html.escape(str(r.get('status') or '-'))}</span></div>"
            f"<div class='detail-kv'><span>榜单徽章</span><span>{badges_detail}</span></div>"
            f"<div class='detail-kv'><span>失败原因/备注</span><span>{note_text}</span></div>"
            f"</div>"
            f"</div>"
            f"</td>"
            f"</tr>"
        )

    # --- 表头构造 ---
    compact_score_th = (
        "<th class='sortable col-score' data-type='num' data-default-dir='desc'>评分</th>"
        if has_score_col
        else ""
    )
    compact_speed_th = (
        "<th class='sortable col-speed' data-type='num' data-default-dir='desc'>下行速度</th>"
        if has_speed
        else ""
    )

    score_th_html = ""
    if has_quality:
        score_th_html += "<th class='sortable' data-type='num' data-default-dir='desc'>质量分</th>"
    if has_overall:
        score_th_html += "<th class='sortable' data-type='num' data-default-dir='desc'>综合分</th>"

    speed_th_html = ""
    if has_speed:
        speed_th_html = (
            "<th class='sortable' data-type='num' data-default-dir='desc'>下行速度</th>"
            "<th class='sortable' data-type='num' data-default-dir='desc'>下载量/耗时</th>"
            "<th>测速源</th>"
            "<th>测速备注</th>"
        )
    speed_meta_html = " · 含下行测速" if has_speed else ""

    notice_html = ""
    if is_speed_only_report:
        notice_html = f"<div class='mode-notice'>{html.escape(speed_only_notice)}</div>"

    # 顶部重构：1 条综合推荐横幅 + 2×2 四栏榜单网格
    if rec_mode == "balanced":
        rec_banner_title = "综合推荐 · 日常全能（质量 70% + 速度 30%）"
    elif rec_mode == "speed_only":
        rec_banner_title = "综合推荐 · 仅测速模式（速度 80% + 延迟 20%）"
    elif rec_mode == "quality_only":
        rec_banner_title = "综合推荐 · 仅质量模式（按质量综合分）"
    else:
        rec_banner_title = "综合推荐 · 日常全能（质量 70% + 速度 30%）"

    if recommended is not None:
        rec_lat = f"{round(recommended['latency_ms'])} ms" if recommended.get("latency_ms") is not None else "-"
        rec_q = f"{recommended['quality_score']:.1f} 分" if recommended.get("quality_score") is not None else "未评估"
        rec_spd = format_speed_text(recommended)
        rec_ov = f"{recommended['overall_score']:.1f}" if recommended.get("overall_score") is not None else "-"
        rec_ip = recommended.get("exit_ip") or "-"
        rec_banner_body = (
            f"<div class='rec-banner-main'>"
            f"<div class='rec-banner-head'>"
            f"<span class='rec-banner-title'>{html.escape(rec_banner_title)}</span>"
            f"<button type='button' class='node-link rec-name' onclick='jumpToRow({recommended['index']})'>"
            f"#{recommended['index']} {html.escape(recommended['name'])}</button>"
            f"</div>"
            f"<div class='rec-metrics'>"
            f"<span>综合 <strong>{rec_ov}</strong></span>"
            f"<span>质量 <strong>{html.escape(rec_q)}</strong></span>"
            f"<span>速度 <strong>{html.escape(rec_spd)}</strong></span>"
            f"<span>延迟 <strong>{html.escape(rec_lat)}</strong></span>"
            f"<span>出口 IP <strong class='mono'>{html.escape(rec_ip)}</strong></span>"
            f"</div>"
            f"</div>"
            f"<div class='rec-reason'>{html.escape(rankings['rec_reason'])}</div>"
        )
    else:
        rec_banner_body = (
            f"<div class='rec-banner-main'>"
            f"<span class='rec-banner-title'>{html.escape(rec_banner_title)}</span>"
            f"<div class='card-empty'>暂无可用节点可推荐</div>"
            f"</div>"
        )

    # 卡 1：流媒体推荐 Top 3
    stream_sub = (
        "全绿优先 · 解锁70% + 速度30%"
        if top_speed
        else "全绿优先 · 按流媒体解锁分排序"
    )
    if top_stream:
        st_items: list[str] = []
        for rank, item in enumerate(top_stream, start=1):
            st_cnt = item["stream_unlocked_count"]
            st_label = f"流媒体全绿 {st_cnt}/5" if item.get("is_stream_all_green") else f"{st_cnt}/5"
            st_badge_cls = "rank-tag rank-tag-green" if item.get("is_stream_all_green") else "rank-tag"
            spd_part = (
                f"{item['speed_mbps']:.1f} Mbps"
                if (item.get("speed_status") in ("OK", "PARTIAL") and item.get("speed_mbps") is not None)
                else "未测速"
            )
            st_meta = f"{spd_part} · 综合 {item['stream_score']:.1f}"
            st_items.append(
                f"<li>"
                f"<span class='rank-num'>{rank}</span>"
                f"<button type='button' class='node-link' onclick='jumpToRow({item['index']})'>"
                f"#{item['index']} {html.escape(item['name'])}</button>"
                f"<span class='rank-val'><span class='{st_badge_cls}'>{html.escape(st_label)}</span>"
                f"<small>{html.escape(st_meta)}</small></span>"
                f"</li>"
            )
        stream_card_body = f"<ol class='rank-list'>{''.join(st_items)}</ol>"
    else:
        empty_stream_msg = (
            "本次仅测速，未采集流媒体解锁数据"
            if is_speed_only_report
            else "暂无有效的流媒体解锁数据"
        )
        stream_card_body = f"<div class='card-empty'>{html.escape(empty_stream_msg)}</div>"

    # 卡 2：极速推荐 Top 3（不看流媒体）
    if top_speed:
        spd_items: list[str] = []
        for rank, item in enumerate(top_speed, start=1):
            lat_part = f"{round(item['latency_ms'])} ms" if item.get("latency_ms") is not None else "-"
            spd_meta = f"{item.get('speed_source') or '-'} · 延迟 {lat_part}"
            spd_items.append(
                f"<li>"
                f"<span class='rank-num'>{rank}</span>"
                f"<button type='button' class='node-link' onclick='jumpToRow({item['index']})'>"
                f"#{item['index']} {html.escape(item['name'])}</button>"
                f"<span class='rank-val'>{html.escape(format_speed_text(item))}"
                f"<small>{html.escape(spd_meta)}</small></span>"
                f"</li>"
            )
        spd_card_body = f"<ol class='rank-list'>{''.join(spd_items)}</ol>"
    else:
        spd_card_body = "<div class='card-empty'>未执行测速或无有效下行速度数据</div>"

    # 卡 3：低延迟推荐 Top 3
    if latency_mode == "balanced":
        latency_sub = "延迟55% + 速度25% + 质量20%"
    elif latency_mode == "speed_only":
        latency_sub = "延迟68% + 速度32%"
    elif latency_mode == "quality_only":
        latency_sub = "延迟72% + 质量28%"
    else:
        latency_sub = "按节点实测延迟排序"

    if top_latency:
        lat_items: list[str] = []
        for rank, item in enumerate(top_latency, start=1):
            lat_disp_item = f"{round(item['latency_ms'])} ms" if item.get("latency_ms") is not None else "-"
            meta_parts: list[str] = []
            if item.get("speed_status") in ("OK", "PARTIAL") and item.get("speed_mbps") is not None:
                meta_parts.append(f"{item['speed_mbps']:.1f} Mbps")
            if item.get("quality_score") is not None:
                meta_parts.append(f"质量 {item['quality_score']:.1f}")
            meta_parts.append(f"综合 {item['latency_score']:.1f}")
            lat_items.append(
                f"<li>"
                f"<span class='rank-num'>{rank}</span>"
                f"<button type='button' class='node-link' onclick='jumpToRow({item['index']})'>"
                f"#{item['index']} {html.escape(item['name'])}</button>"
                f"<span class='rank-val'>{html.escape(lat_disp_item)}"
                f"<small>{html.escape(' · '.join(meta_parts))}</small></span>"
                f"</li>"
            )
        latency_card_body = f"<ol class='rank-list'>{''.join(lat_items)}</ol>"
    else:
        latency_card_body = "<div class='card-empty'>暂无有效的延迟探测数据</div>"

    # 卡 4：质量评估 Top 3
    if top_quality:
        q_items: list[str] = []
        for rank, item in enumerate(top_quality, start=1):
            q_meta = f"{item.get('ip_attr') or '-'} · 风险 {item.get('scamalytics') or 'N/A'} · 解锁 {item['unlocked_count']}/8"
            q_items.append(
                f"<li>"
                f"<span class='rank-num'>{rank}</span>"
                f"<button type='button' class='node-link' onclick='jumpToRow({item['index']})'>"
                f"#{item['index']} {html.escape(item['name'])}</button>"
                f"<span class='rank-val'>{item['quality_score']:.1f} 分"
                f"<small>{html.escape(q_meta)}</small></span>"
                f"</li>"
            )
        q_card_body = f"<ol class='rank-list'>{''.join(q_items)}</ol>"
    else:
        empty_q_msg = (
            "本次仅测速，未采集归属/风险分/解锁数据；如需质量排行请使用模式 [2]"
            if is_speed_only_report
            else "暂无有效的 IP 质量检测数据"
        )
        q_card_body = f"<div class='card-empty'>{html.escape(empty_q_msg)}</div>"

    total_count = len(results)
    ok_count = sum(1 for r in results if r["status"] == "OK")
    fail_count = total_count - ok_count
    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>节点批量 IP 质量检测报告 - {ts}</title>
<style>
  :root {{
    --bg:#faf8f5; --surface:#ffffff; --surface-alt:#f3efe9; --surface-soft:#faf6f0;
    --fg:#1f2428; --muted:#636b73; --line:#e3ded6;
    --accent:#b65031; --speed:#1f5f8b; --stream:#0f766e; --latency:#9a6314; --ok:#2e6f40; --warn:#9a6314; --fail:#9e3131;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:26px 24px 36px; background:var(--bg); color:var(--fg); font:13.5px/1.55 "PingFang SC","Microsoft YaHei",system-ui,sans-serif; }}
  .wrap {{ max-width:1500px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:23px; font-weight:700; letter-spacing:-0.01em; }}
  .meta {{ color:var(--muted); margin-bottom:14px; font-size:12.5px; border-bottom:1px solid var(--line); padding-bottom:11px; }}
  .mode-notice {{ margin-bottom:14px; padding:9px 14px; background:#fff7ed; border:1px solid #f0cfa9; border-left:3px solid var(--accent); color:#7c3a1d; font-size:13px; border-radius:3px; }}
  .rec-banner {{ display:flex; align-items:center; justify-content:space-between; gap:12px 20px; flex-wrap:wrap; background:var(--surface); border:1px solid var(--line); border-left:3px solid var(--accent); padding:13px 16px; border-radius:3px; margin-bottom:12px; }}
  .rec-banner-main {{ min-width:0; flex:1 1 520px; }}
  .rec-banner-head {{ display:flex; align-items:baseline; gap:8px 14px; flex-wrap:wrap; margin-bottom:5px; }}
  .rec-banner-title {{ font-size:11.5px; font-weight:700; letter-spacing:0.04em; color:var(--accent); white-space:nowrap; }}
  .summary-grid {{ display:grid; grid-template-columns:repeat(2, minmax(0, 1fr)); gap:12px; margin-bottom:16px; }}
  @media (max-width: 900px) {{ .summary-grid {{ grid-template-columns:1fr; }} }}
  .summary-card {{ background:var(--surface); border:1px solid var(--line); border-top:2px solid var(--fg); padding:13px 15px; border-radius:3px; min-width:0; }}
  .summary-card.card-stream {{ border-top-color:var(--stream); }}
  .summary-card.card-speed {{ border-top-color:var(--speed); }}
  .summary-card.card-latency {{ border-top-color:var(--latency); }}
  .summary-card.card-quality {{ border-top-color:var(--ok); }}
  .card-head {{ display:flex; align-items:baseline; justify-content:space-between; gap:8px; flex-wrap:wrap; margin-bottom:8px; border-bottom:1px solid var(--surface-alt); padding-bottom:5px; }}
  .card-title {{ font-size:12px; font-weight:700; letter-spacing:0.03em; color:var(--muted); }}
  .card-sub {{ font-size:11px; color:var(--muted); }}
  .card-stream .card-title {{ color:var(--stream); }}
  .card-speed .card-title {{ color:var(--speed); }}
  .card-latency .card-title {{ color:var(--latency); }}
  .card-quality .card-title {{ color:var(--ok); }}
  .card-empty {{ color:var(--muted); font-size:12.5px; padding:6px 0; }}
  .node-link {{ border:0; background:none; padding:0; color:var(--fg); font:inherit; font-weight:600; text-align:left; cursor:pointer; max-width:100%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .node-link:hover {{ color:var(--accent); text-decoration:underline; }}
  .rec-name {{ font-size:15.5px; font-weight:700; display:inline-block; }}
  .rec-metrics {{ display:flex; flex-wrap:wrap; gap:6px 14px; font-size:12px; color:var(--muted); }}
  .rec-metrics strong {{ color:var(--fg); font-weight:700; }}
  .rec-reason {{ font-size:12px; color:var(--fg); background:var(--surface-soft); border:1px solid var(--line); padding:6px 10px; border-radius:3px; flex:0 1 auto; max-width:520px; }}
  .rank-list {{ list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:7px; }}
  .rank-list li {{ display:grid; grid-template-columns:18px minmax(0, 1fr) auto; align-items:start; gap:8px; font-size:12.5px; }}
  .rank-num {{ display:inline-flex; align-items:center; justify-content:center; width:18px; height:18px; margin-top:1px; border-radius:2px; background:var(--surface-alt); color:var(--muted); font-size:11px; font-weight:700; }}
  .rank-val {{ text-align:right; font-weight:600; color:var(--fg); white-space:nowrap; line-height:1.3; }}
  .rank-val small {{ display:block; font-weight:400; font-size:11px; color:var(--muted); margin-top:1px; }}
  .rank-tag {{ font-weight:600; color:var(--fg); }}
  .rank-tag-green {{ color:var(--stream); background:#e6f4f2; border:1px solid #b8ded9; padding:0 5px; border-radius:2px; font-size:11.5px; }}

  /* 工具栏：包含框 + 排除框 + 状态筛选 + 视图切换 + 清空 */
  .toolbar {{ display:flex; gap:8px 10px; align-items:center; margin-bottom:12px; flex-wrap:wrap; }}
  .search-input {{ flex:1 1 230px; min-width:190px; max-width:300px; padding:7px 10px; border:1px solid var(--line); background:var(--surface); border-radius:3px; font-size:12.5px; color:var(--fg); }}
  .search-input:focus {{ outline:none; border-color:var(--fg); }}
  .search-exclude {{ border-color:#e5cbc4; background:#fffdfb; }}
  .search-exclude:focus {{ border-color:var(--fail); }}
  .seg-group {{ display:inline-flex; border:1px solid var(--line); border-radius:3px; overflow:hidden; background:var(--surface); flex-wrap:wrap; }}
  .filter-btn, .view-btn {{ border:0; border-right:1px solid var(--line); background:transparent; color:var(--muted); padding:6.5px 10px; font-size:12.5px; cursor:pointer; line-height:1.2; transition:background 0.12s, color 0.12s; white-space:nowrap; }}
  .filter-btn:last-child, .view-btn:last-child {{ border-right:0; }}
  .filter-btn:hover, .view-btn:hover {{ background:var(--surface-alt); color:var(--fg); }}
  .filter-btn.active, .view-btn.active {{ background:var(--fg); color:#fff; font-weight:600; }}
  .filter-btn.active[data-status="ok"] {{ background:var(--ok); }}
  .filter-btn.active[data-status="fail"] {{ background:var(--fail); }}
  .filter-btn.active[data-status="featured"] {{ background:var(--accent); }}
  .clear-btn {{ border:1px solid var(--line); background:var(--surface); color:var(--muted); padding:6px 10px; font-size:12.5px; border-radius:3px; cursor:pointer; line-height:1.2; }}
  .clear-btn:hover:not(:disabled) {{ background:var(--surface-alt); color:var(--fg); border-color:#cfc8bd; }}
  .clear-btn:disabled {{ opacity:0.45; cursor:default; }}
  .stat {{ color:var(--muted); font-size:12.5px; margin-left:auto; white-space:nowrap; }}

  /* 公共表格元素 */
  .tbl-wrap {{ border-top:2px solid var(--fg); border-bottom:1px solid var(--line); background:var(--surface); }}
  table {{ width:100%; font-size:12.5px; }}
  th, td {{ border-bottom:1px solid var(--line); text-align:left; vertical-align:middle; }}
  th {{ background:var(--surface-alt); font-weight:600; color:var(--fg); white-space:nowrap; position:sticky; top:0; z-index:2; }}
  th.sortable {{ cursor:pointer; user-select:none; }}
  th.sortable:hover {{ background:#e9e2d8; }}
  th.sort-asc::after {{ content:" ▲"; color:var(--accent); font-size:10px; }}
  th.sort-desc::after {{ content:" ▼"; color:var(--accent); font-size:10px; }}
  td.num, .num {{ font-variant-numeric:tabular-nums; }}
  .mono {{ font-family:"JetBrains Mono","Cascadia Code",Consolas,monospace; font-size:12px; }}
  .badges {{ display:inline-flex; gap:3px; margin-left:5px; vertical-align:middle; flex-wrap:wrap; }}
  .badge {{ display:inline-block; padding:0 5px; border-radius:2px; font-size:10.5px; font-weight:600; line-height:1.45; white-space:nowrap; }}
  .badge-rec {{ background:#b65031; color:#fff; }}
  .badge-stream {{ background:#e6f4f2; color:#0f766e; border:1px solid #b8ded9; }}
  .badge-latency {{ background:#fdf4e3; color:#9a6314; border:1px solid #ecd5aa; }}
  .badge-speed {{ background:#e8f1f8; color:#1f5f8b; border:1px solid #c6dced; }}
  .badge-quality {{ background:#e9f4ec; color:#2e6f40; border:1px solid #c4e0cb; }}

  /* 紧凑总览表（自适应 100% 宽，1280px~1520px 桌面屏零横向滚动条） */
  .tbl-wrap-compact {{ overflow-x:auto; }}
  #tbl-compact {{ width:100%; border-collapse:collapse; table-layout:auto; }}
  #tbl-compact th, #tbl-compact td {{ padding:8px 8px; }}
  #tbl-compact .col-idx {{ width:40px; text-align:right; color:var(--muted); padding-right:10px; }}
  #tbl-compact .col-node {{ min-width:170px; max-width:290px; }}
  #tbl-compact .col-score {{ width:86px; white-space:nowrap; }}
  #tbl-compact .col-exit {{ min-width:140px; max-width:225px; }}
  #tbl-compact .col-attr {{ width:108px; white-space:nowrap; }}
  #tbl-compact .col-unlock {{ width:208px; }}
  #tbl-compact .col-speed {{ width:146px; white-space:nowrap; }}
  #tbl-compact .col-action {{ width:54px; text-align:center; padding-left:4px; padding-right:6px; }}
  .cell-main {{ font-weight:600; color:var(--fg); line-height:1.35; }}
  .cell-sub {{ font-size:11.5px; color:var(--muted); line-height:1.3; margin-top:2px; overflow:hidden; text-overflow:ellipsis; }}
  .node-title {{ word-break:break-word; }}
  .exit-ip {{ font-weight:600; word-break:break-all; }}
  .fail-reason {{ color:var(--fail); font-weight:600; word-break:break-word; }}
  .spd-tag {{ display:inline-block; margin-left:4px; font-size:10.5px; color:var(--warn); font-weight:600; }}
  .spd-muted {{ color:var(--muted); font-weight:500; }}
  .spd-fail {{ color:var(--fail); font-weight:500; }}
  #tbl-compact tr.node-row.fail td {{ background:#fdf6f6; }}
  #tbl-compact tr.node-row.fail .cell-main:not(.node-title) {{ color:var(--fail); }}
  #tbl-compact tr.node-row.is-rec td:first-child {{ border-left:3px solid var(--accent); }}
  #tbl-compact tr.node-row.is-rec td {{ background:#fffaf6; }}
  #tbl-compact tr.node-row.is-featured td:first-child {{ border-left:3px solid #d9d0c3; }}
  #tbl-compact tr.node-row:hover td {{ background:#f7f3ed; }}
  #tbl-compact tr.node-row.is-expanded td {{ border-bottom-color:transparent; background:#f7f3ed; }}

  /* 迷你解锁胶囊 */
  .unlock-stack {{ display:flex; flex-direction:column; gap:3px; }}
  .unlock-line {{ display:flex; gap:3px; flex-wrap:nowrap; align-items:center; }}
  .pill {{ display:inline-block; padding:1px 4px; border-radius:2px; font-size:10.5px; font-weight:600; line-height:1.3; border:1px solid transparent; white-space:nowrap; cursor:default; }}
  .pill-ok {{ background:#e9f4ec; color:#245a33; border-color:#c4e0cb; }}
  .pill-warn {{ background:#fdf4e3; color:#8a5510; border-color:#ecd5aa; }}
  .pill-block {{ background:#fbecec; color:#8f2a2a; border-color:#e8c4c4; }}
  .pill-na {{ background:#f2efe9; color:#7c8288; border-color:#e3ded6; }}
  .unlock-empty {{ font-size:12px; color:#8d949b; }}

  /* 详情按钮与展开抽屉 */
  .detail-btn {{ border:1px solid var(--line); background:var(--surface); color:var(--muted); padding:3px 7px; border-radius:2px; font-size:11.5px; cursor:pointer; line-height:1.3; white-space:nowrap; }}
  .detail-btn:hover {{ background:var(--surface-alt); color:var(--fg); border-color:#cfc8bd; }}
  .detail-btn[aria-expanded="true"] {{ background:var(--fg); color:#fff; border-color:var(--fg); }}
  #tbl-compact tr.detail-row td {{ background:var(--surface-soft); padding:0; border-bottom:1px solid #d9d2c7; }}
  #tbl-compact tr.detail-row.fail td {{ background:#fbf4f4; }}
  .detail-panel {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(230px, 1fr)); gap:10px 18px; padding:11px 14px 12px 46px; }}
  .detail-group {{ min-width:0; }}
  .detail-group-unlock {{ grid-column:span 2; }}
  @media (max-width: 980px) {{ .detail-group-unlock {{ grid-column:span 1; }} .detail-panel {{ padding-left:14px; }} }}
  .detail-group-title {{ font-size:11px; font-weight:700; color:var(--muted); letter-spacing:0.04em; margin-bottom:5px; border-bottom:1px solid var(--line); padding-bottom:2px; }}
  .detail-kv {{ display:grid; grid-template-columns:82px minmax(0, 1fr); gap:6px; font-size:12px; line-height:1.45; margin-bottom:2px; }}
  .detail-kv > span:first-child {{ color:var(--muted); }}
  .detail-kv > span:last-child {{ color:var(--fg); word-break:break-word; }}
  .unlock-grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(175px, 1fr)); gap:4px 12px; }}
  .unlock-kv {{ display:flex; justify-content:space-between; gap:8px; font-size:12px; padding:2px 6px; background:var(--surface); border:1px solid var(--line); border-radius:2px; }}
  .uk-name {{ color:var(--muted); font-weight:600; white-space:nowrap; }}
  .uk-val {{ color:var(--fg); text-align:right; word-break:break-word; }}

  /* 宽表明细表（限制视口高度，冻结前两列，滚动条随时可见） */
  .tbl-wrap-wide {{ max-height:72vh; overflow:auto; }}
  #tbl-wide {{ border-collapse:separate; border-spacing:0; white-space:nowrap; }}
  #tbl-wide th, #tbl-wide td {{ padding:8px 10px; }}
  #tbl-wide td.name {{ font-weight:600; max-width:300px; overflow:hidden; text-overflow:ellipsis; }}
  #tbl-wide td.num {{ font-weight:600; }}
  #tbl-wide th.sticky-col-1, #tbl-wide td.sticky-col-1 {{ position:sticky; left:0; width:44px; min-width:44px; max-width:44px; text-align:right; padding-right:8px; }}
  #tbl-wide th.sticky-col-2, #tbl-wide td.sticky-col-2 {{ position:sticky; left:44px; min-width:210px; max-width:300px; border-right:1px solid var(--line); }}
  #tbl-wide thead th.sticky-col-1, #tbl-wide thead th.sticky-col-2 {{ z-index:3; background:var(--surface-alt); }}
  #tbl-wide tbody td.sticky-col-1, #tbl-wide tbody td.sticky-col-2 {{ z-index:1; background:var(--surface); }}
  #tbl-wide tr.fail td {{ color:var(--fail); background:#fdf6f6; }}
  #tbl-wide tr.fail td.sticky-col-1, #tbl-wide tr.fail td.sticky-col-2 {{ background:#fdf6f6; }}
  #tbl-wide tr.is-rec td {{ background:#fffaf6; }}
  #tbl-wide tr.is-rec td.sticky-col-1, #tbl-wide tr.is-rec td.sticky-col-2 {{ background:#fffaf6; }}
  #tbl-wide tr.is-rec td.sticky-col-1 {{ border-left:3px solid var(--accent); }}
  #tbl-wide tr.is-featured td.sticky-col-1 {{ border-left:3px solid #d9d0c3; }}
  #tbl-wide tr:hover td, #tbl-wide tr:hover td.sticky-col-1, #tbl-wide tr:hover td.sticky-col-2 {{ background:#f7f3ed; }}

  /* 定位高亮动画 */
  @keyframes rowFlash {{ 0% {{ background:#f9e5d4; }} 100% {{ background:transparent; }} }}
  tr.row-flash td, tr.row-flash td.sticky-col-1, tr.row-flash td.sticky-col-2 {{ animation:rowFlash 1.5s ease-out; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>节点批量 IP 质量检测报告</h1>
  <div class="meta">时间：{ts} · 来源：{html.escape(source_label)} · 共 {total_count} 条（正常 {ok_count} 条 / 失败 {fail_count} 条）{speed_meta_html} · 全部请求经本地隔离 Mihomo + 远端 DNS</div>
  {notice_html}
  <section class="rec-banner" aria-label="综合推荐">
    {rec_banner_body}
  </section>
  <section class="summary-grid" aria-label="四栏排行榜">
    <div class="summary-card card-stream">
      <div class="card-head">
        <span class="card-title">流媒体推荐 Top 3</span>
        <span class="card-sub">{html.escape(stream_sub)}</span>
      </div>
      {stream_card_body}
    </div>
    <div class="summary-card card-speed">
      <div class="card-head">
        <span class="card-title">极速推荐 Top 3</span>
        <span class="card-sub">不看流媒体 · 纯看下载速度</span>
      </div>
      {spd_card_body}
    </div>
    <div class="summary-card card-latency">
      <div class="card-head">
        <span class="card-title">低延迟推荐 Top 3</span>
        <span class="card-sub">{html.escape(latency_sub)}</span>
      </div>
      {latency_card_body}
    </div>
    <div class="summary-card card-quality">
      <div class="card-head">
        <span class="card-title">质量评估 Top 3</span>
        <span class="card-sub">解锁60 + 纯净20 + 属性10 + 延迟10</span>
      </div>
      {q_card_body}
    </div>
  </section>
  <div class="toolbar">
    <input id="q" class="search-input" type="search" placeholder="包含关键词（如 流媒体 / 低延迟，| 或逗号分隔）..." aria-label="包含关键词筛选" />
    <input id="q-exclude" class="search-input search-exclude" type="search" placeholder="排除关键词（逗号/|/空格分隔，命中即隐藏）..." aria-label="排除关键词筛选" />
    <div class="seg-group status-filter" role="group" aria-label="按检测状态筛选">
      <button type="button" class="filter-btn active" data-status="all" aria-pressed="true">全部 ({total_count})</button>
      <button type="button" class="filter-btn" data-status="ok" aria-pressed="false">仅正常 ({ok_count})</button>
      <button type="button" class="filter-btn" data-status="fail" aria-pressed="false">仅失败 ({fail_count})</button>
      <button type="button" class="filter-btn" data-status="featured" aria-pressed="false">榜单/推荐 ({featured_count})</button>
    </div>
    <div class="seg-group view-toggle" role="group" aria-label="切换表格视图">
      <button type="button" class="view-btn active" data-view="compact" aria-pressed="true">紧凑总览</button>
      <button type="button" class="view-btn" data-view="wide" aria-pressed="false">宽表明细</button>
    </div>
    <button type="button" class="clear-btn" id="btn-clear" disabled>清空</button>
    <span class="stat" id="stat">显示 {total_count} / {total_count}</span>
  </div>

  <div id="view-compact" class="tbl-wrap tbl-wrap-compact">
    <table id="tbl-compact">
      <thead>
        <tr>
          <th class="sortable col-idx" data-type="num" data-default-dir="asc">#</th>
          <th class="col-node">节点 / 标识</th>
          {compact_score_th}
          <th class="sortable col-exit" data-type="num" data-default-dir="asc">出口 / 延迟</th>
          <th class="col-attr">属性 / 风险</th>
          <th class="col-unlock">解锁概览</th>
          {compact_speed_th}
          <th class="col-action">详情</th>
        </tr>
      </thead>
      <tbody>{''.join(compact_rows_html)}</tbody>
    </table>
  </div>

  <div id="view-wide" class="tbl-wrap tbl-wrap-wide" hidden>
    <table id="tbl-wide">
      <thead>
        <tr>
          <th class="sortable sticky-col-1" data-type="num" data-default-dir="asc">#</th>
          <th class="sticky-col-2">节点</th>
          <th>协议</th><th>栈</th>{score_th_html}
          <th class="sortable" data-type="num" data-default-dir="asc">延迟</th>
          <th>出口 IP</th><th>地区 / ASN</th><th>属性</th><th>Scamalytics</th>
          <th>ChatGPT</th><th>Claude</th><th>Gemini</th><th>Netflix</th><th>Disney+</th><th>YouTube</th><th>TikTok</th><th>Reddit</th>
          {speed_th_html}
        </tr>
      </thead>
      <tbody>{''.join(wide_rows_html)}</tbody>
    </table>
  </div>
</div>
<script>
const q = document.getElementById('q');
const qExclude = document.getElementById('q-exclude');
const btnClear = document.getElementById('btn-clear');
const stat = document.getElementById('stat');
const filterBtns = Array.from(document.querySelectorAll('.filter-btn'));
const viewBtns = Array.from(document.querySelectorAll('.view-btn'));
const viewCompact = document.getElementById('view-compact');
const viewWide = document.getElementById('view-wide');
const tblCompact = document.getElementById('tbl-compact');
const tblWide = document.getElementById('tbl-wide');
const compactTbody = tblCompact.querySelector('tbody');
const wideTbody = tblWide.querySelector('tbody');
const compactRows = Array.from(compactTbody.querySelectorAll('tr.node-row'));
const wideRows = Array.from(wideTbody.querySelectorAll('tr'));
const detailRowMap = new Map();
compactTbody.querySelectorAll('tr.detail-row').forEach((dr) => {{
  detailRowMap.set(dr.dataset.detailFor, dr);
}});

let currentStatus = 'all';
let currentView = 'compact';

// 统一分词：包含框按逗号/分号/竖线切；排除框额外支持空白分隔
function splitTerms(raw, splitSpace) {{
  if (!raw) return [];
  const sep = splitSpace ? /[,，|;；\\s]+/ : /[,，|;；]+/;
  return raw.split(sep).map((s) => s.trim().toLowerCase()).filter(Boolean);
}}

function setStatusFilter(status) {{
  currentStatus = status || 'all';
  filterBtns.forEach((b) => {{
    const active = b.dataset.status === currentStatus;
    b.classList.toggle('active', active);
    b.setAttribute('aria-pressed', active ? 'true' : 'false');
  }});
}}

function collapseDetailRow(mainRow) {{
  const dr = detailRowMap.get(mainRow.dataset.rowKey);
  if (dr) dr.hidden = true;
  mainRow.classList.remove('is-expanded');
  const btn = mainRow.querySelector('.detail-btn');
  if (btn) {{
    btn.textContent = '详情';
    btn.setAttribute('aria-expanded', 'false');
  }}
}}

// 联合应用状态、包含（任一命中）与排除（命中即隐藏）筛选，同时同步双视图
function applyFilters() {{
  const incTerms = splitTerms(q.value, false);
  const excTerms = splitTerms(qExclude.value, true);
  let shown = 0;
  let excludedByKw = 0;

  for (const tr of compactRows) {{
    const matchStatus = currentStatus === 'all'
      || (currentStatus === 'featured' ? (tr.dataset.featured === '1' && tr.dataset.status === 'ok') : tr.dataset.status === currentStatus);
    const hay = tr.dataset.search || '';
    const matchInc = incTerms.length === 0 || incTerms.some((t) => hay.includes(t));
    const matchExc = excTerms.length > 0 && excTerms.some((t) => hay.includes(t));
    const hit = matchStatus && matchInc && !matchExc;
    tr.style.display = hit ? '' : 'none';
    if (!hit) {{
      collapseDetailRow(tr);
      if (matchStatus && matchInc && matchExc) excludedByKw++;
    }} else {{
      shown++;
    }}
  }}

  for (const tr of wideRows) {{
    const matchStatus = currentStatus === 'all'
      || (currentStatus === 'featured' ? (tr.dataset.featured === '1' && tr.dataset.status === 'ok') : tr.dataset.status === currentStatus);
    const hay = tr.dataset.search || '';
    const matchInc = incTerms.length === 0 || incTerms.some((t) => hay.includes(t));
    const matchExc = excTerms.length > 0 && excTerms.some((t) => hay.includes(t));
    tr.style.display = (matchStatus && matchInc && !matchExc) ? '' : 'none';
  }}

  let text = `显示 ${{shown}} / ${{compactRows.length}}`;
  if (excludedByKw > 0) text += `（已排除 ${{excludedByKw}} 条）`;
  stat.textContent = text;
  btnClear.disabled = !(q.value.trim() || qExclude.value.trim() || currentStatus !== 'all');
}}

function switchView(view) {{
  currentView = view === 'wide' ? 'wide' : 'compact';
  viewCompact.hidden = currentView !== 'compact';
  viewWide.hidden = currentView !== 'wide';
  viewBtns.forEach((b) => {{
    const active = b.dataset.view === currentView;
    b.classList.toggle('active', active);
    b.setAttribute('aria-pressed', active ? 'true' : 'false');
  }});
  applyFilters();
}}

function toggleDetail(rowKey, btn) {{
  const dr = detailRowMap.get(rowKey);
  const mainRow = compactTbody.querySelector(`tr.node-row[data-row-key="${{rowKey}}"]`);
  if (!dr || !mainRow) return;
  const willOpen = dr.hidden;
  dr.hidden = !willOpen;
  mainRow.classList.toggle('is-expanded', willOpen);
  if (btn) {{
    btn.textContent = willOpen ? '收起' : '详情';
    btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
  }}
}}

// 点击排行榜节点时自动清空筛选、在当前激活视图中定位并短暂闪烁高亮
function jumpToRow(idx) {{
  q.value = '';
  qExclude.value = '';
  setStatusFilter('all');
  applyFilters();
  const target = currentView === 'wide'
    ? (wideTbody.querySelector(`tr[data-idx="${{idx}}"][data-status="ok"]`) || wideTbody.querySelector(`tr[data-idx="${{idx}}"]`))
    : (compactTbody.querySelector(`tr.node-row[data-idx="${{idx}}"][data-status="ok"]`) || compactTbody.querySelector(`tr.node-row[data-idx="${{idx}}"]`));
  if (!target) return;
  target.scrollIntoView({{ behavior: 'smooth', block: 'center' }});
  target.classList.remove('row-flash');
  void target.offsetWidth;
  target.classList.add('row-flash');
  setTimeout(() => target.classList.remove('row-flash'), 1500);
}}

// 独立绑定表头点击数值排序（紧凑视图排序时保证详情抽屉行始终紧跟主行）
function bindSorting(tableEl, isCompact) {{
  const tbody = tableEl.querySelector('tbody');
  const headers = Array.from(tableEl.querySelectorAll('thead th'));
  let sortCol = -1;
  let sortDir = 1;
  headers.forEach((th, idx) => {{
    if (!th.classList.contains('sortable')) return;
    th.addEventListener('click', () => {{
      if (sortCol === idx) {{
        sortDir = -sortDir;
      }} else {{
        sortCol = idx;
        sortDir = th.dataset.defaultDir === 'desc' ? -1 : 1;
      }}
      headers.forEach((h) => h.classList.remove('sort-asc', 'sort-desc'));
      th.classList.add(sortDir === 1 ? 'sort-asc' : 'sort-desc');
      const isNum = th.dataset.type === 'num';
      const targetRows = isCompact ? compactRows : wideRows;
      const sorted = targetRows.slice().sort((a, b) => {{
        const cellA = a.children[idx];
        const cellB = b.children[idx];
        if (isNum) {{
          const rawA = cellA ? cellA.dataset.sort : '';
          const rawB = cellB ? cellB.dataset.sort : '';
          const numA = rawA !== undefined && rawA !== '' ? parseFloat(rawA) : NaN;
          const numB = rawB !== undefined && rawB !== '' ? parseFloat(rawB) : NaN;
          const hasA = !Number.isNaN(numA);
          const hasB = !Number.isNaN(numB);
          if (hasA && hasB) return (numA - numB) * sortDir;
          if (hasA) return -1;
          if (hasB) return 1;
          return 0;
        }}
        return (cellA ? cellA.textContent : '').localeCompare(cellB ? cellB.textContent : '', 'zh-CN') * sortDir;
      }});
      sorted.forEach((tr) => {{
        tbody.appendChild(tr);
        if (isCompact) {{
          const dr = detailRowMap.get(tr.dataset.rowKey);
          if (dr) tbody.appendChild(dr);
        }}
      }});
    }});
  }});
}}

q.addEventListener('input', applyFilters);
qExclude.addEventListener('input', applyFilters);
btnClear.addEventListener('click', () => {{
  q.value = '';
  qExclude.value = '';
  setStatusFilter('all');
  applyFilters();
}});
filterBtns.forEach((btn) => {{
  btn.addEventListener('click', () => {{
    setStatusFilter(btn.dataset.status || 'all');
    applyFilters();
  }});
}});
viewBtns.forEach((btn) => {{
  btn.addEventListener('click', () => {{
    switchView(btn.dataset.view || 'compact');
  }});
}});

bindSorting(tblCompact, true);
bindSorting(tblWide, false);
applyFilters();
</script>
</body>
</html>
"""
    html_path.write_text(html_doc, encoding="utf-8")

    return {"csv": csv_path, "html": html_path}


# ---------- CLI 参数与主流程 ----------
def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Windows 批量节点 / Clash 订阅 IP 质量检测工具（单实例 Mihomo 隔离端口版）"
    )
    parser.add_argument("input", nargs="?", help="Clash 订阅 URL、本地 YAML 文件路径或节点链接文本文件路径")
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="从标准输入粘贴多条节点链接或订阅内容",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="交互式引导（供 run.bat 调用，安全处理含 | 与 & 的输入）",
    )
    parser.add_argument(
        "--sub-proxy",
        default="",
        help="拉取订阅 URL 时使用的代理（如 http://127.0.0.1:7890）",
    )
    parser.add_argument("--mihomo", default=str(DEFAULT_MIHOMO_PATH), help="mihomo.exe 路径（默认 tools/ip-batch-check/bin/mihomo.exe）")
    parser.add_argument("--include", default="", help="仅保留匹配关键词/正则的节点（如 '香港|SG|日本' 或 '香港,SG'）")
    parser.add_argument("--exclude", default="", help="排除匹配关键词/正则的节点")
    parser.add_argument("--no-default-exclude", action="store_true", help="关闭默认的机场公告/剩余流量节点排除")
    parser.add_argument("--type", default="", help="按协议过滤（逗号分隔，如 vless,hy2,trojan,ss）")
    parser.add_argument("--pick", default="", help="按序号精确选择（如 '1,3,5-8'）")
    parser.add_argument("--limit", type=int, default=0, help="最多测试前 N 个节点")
    parser.add_argument("--list", action="store_true", help="仅列出过滤后的节点列表，不启动检测或测速")
    parser.add_argument("--dual", action="store_true", help="同时测试 IPv4 与 IPv6 出口")
    parser.add_argument("--ipv6", action="store_true", help="仅测试 IPv6 出口")
    parser.add_argument("--no-unlock", action="store_true", help="跳过流媒体与 AI 解锁检测（速度更快）")
    parser.add_argument("--speed", action="store_true", help="开启节点到本地下行测速")
    parser.add_argument("--speed-only", action="store_true", help="仅测速模式（自动启用 --speed，跳过 IP 属性/风险库/解锁）")
    parser.add_argument("--speed-bytes", type=int, default=20, help="单节点测速下载大小 MB（1~200，默认 20）")
    parser.add_argument("--speed-timeout", type=int, default=10, help="单节点测速超时秒数（3~120，默认 10）")
    parser.add_argument("--speed-concurrency", type=int, default=2, help="测速阶段并发数（1~10，默认 2；300M 宽带推荐 2，测极限峰值填 1）")
    parser.add_argument("--speed-url", default="", help="自定义测速下载 URL（留空使用内置 CF/OVH/Hetzner 主备）")
    parser.add_argument("-c", "--concurrency", type=int, default=20, help="并发检测节点数（默认 20）")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="报告导出目录")
    return parser


def read_interactive_paste() -> tuple[str, bool]:
    """
    交互式多行粘贴读取（替代 sys.stdin.read()，彻底避免 Windows 下 Ctrl+Z 阻塞/吃节点/EOF 崩溃）：
    - 保留节点间的单个空行；
    - 支持输入 END 回车，或在已有内容后连续按两次回车结束；
    - 兼容用户习惯性输入 Ctrl+Z（同行 \x1a 会保留节点内容并立即结束，EOFError 会优雅收尾）。
    返回：(粘贴的文本内容, 是否触发了 stdin EOF)。
    """
    print("请粘贴节点链接或 Clash YAML 内容：")
    print("  （完成后在新一行输入 END 回车，或直接连按两次回车结束；无需按 Ctrl+Z）")
    lines: list[str] = []
    has_content = False
    empty_streak = 0
    hit_eof = False

    while True:
        try:
            raw_line = input()
        except EOFError:
            hit_eof = True
            break

        # 兼容 Windows 控制台同行误按 Ctrl+Z：去掉 \x1a 保留有效节点内容后直接结束
        if "\x1a" in raw_line:
            cleaned = raw_line.replace("\x1a", "")
            if cleaned.strip():
                lines.append(cleaned)
                has_content = True
            break

        stripped = raw_line.strip()
        if stripped.upper() == "END":
            break

        if not stripped:
            empty_streak += 1
            if has_content and empty_streak >= 2:
                break
            lines.append(raw_line)
        else:
            empty_streak = 0
            has_content = True
            lines.append(raw_line)

    # 移除末尾多余空行，避免干扰后续解析
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines), hit_eof


def safe_prompt(prompt: str, default: str = "", eof_flag: list[bool] | None = None) -> str:
    """交互式提问包装：若 stdin 已到达 EOF，则直接返回默认值，防止抛出 EOFError 闪退。"""
    if eof_flag is not None and eof_flag[0]:
        print(f"{prompt}{default}")
        return default
    try:
        return input(prompt)
    except EOFError:
        if eof_flag is not None:
            eof_flag[0] = True
        print(default)
        return default


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.interactive:
        eof_flag = [False]
        print("================================================================")
        print("  Windows 批量节点 / Clash 订阅 IP 质量检测与测速工具")
        print("  内核: mihomo.exe (单实例隔离端口) + 系统 curl.exe (远端DNS)")
        print("================================================================")
        print()
        if not check_and_prepare_environment(
            Path(args.mihomo).expanduser(),
            Path(args.output_dir),
            interactive=True,
            proxy_url=args.sub_proxy,
            check_mihomo=True,
            verbose=True,
        ):
            return 1
        print("请选择运行模式：")
        print("  [1] 仅 IP 质量检测（含归属/风险分/解锁，不测速）")
        print("  [2] 完整检测：IP 质量 + 节点测速（推荐，含全部质量指标 + 速度）")
        print("  [3] 仅测速模式（快速，跳过归属/风险分/解锁，仅测连通+IP+速度）")
        run_mode = safe_prompt("请输入 1 / 2 / 3（默认 1）: ", "1", eof_flag).strip() or "1"
        if run_mode not in ("1", "2", "3"):
            print(f"[提示] 无效模式 '{run_mode}'，已按默认 [1] 仅 IP 质量检测处理。")
            run_mode = "1"
        if run_mode == "2":
            args.speed = True
        elif run_mode == "3":
            args.speed_only = True

        print()
        print("请选择输入方式：")
        print("  [1] 输入 Clash 订阅 URL 或本地文件 (.yaml / .txt)")
        print("  [2] 直接粘贴多条节点链接 (vless/vmess/ss/trojan/hy2/tuic) 或 Clash 节点 (- {...})")
        mode = safe_prompt("请输入 1 或 2（默认 1）: ", "1", eof_flag).strip() or "1"
        if mode == "2":
            raw_content, paste_eof = read_interactive_paste()
            if paste_eof:
                eof_flag[0] = True
                print("[提示] 检测到输入结束(EOF)，后续筛选/参数将直接采用默认值开始检测。")
            source_label = "stdin"
            print(f"[已接收粘贴内容] 共 {len([ln for ln in raw_content.splitlines() if ln.strip()])} 行有效内容，继续设置参数...")
        else:
            src = safe_prompt("请粘贴订阅 URL 或拖拽本地文件到此窗口后回车: ", "", eof_flag).strip().strip('"').strip("'")
            if not src:
                print("[错误] 未输入订阅地址或文件路径。", file=sys.stderr)
                return 1
            args.sub_proxy = safe_prompt("拉取订阅用代理（留空直连，如 http://127.0.0.1:7890）: ", "", eof_flag).strip()
            raw_content = load_source_content(src, sub_proxy=args.sub_proxy)
            source_label = mask_url(src)
        args.include = safe_prompt("包含过滤关键词（如 香港|SG|日本，留空测全部）: ", "", eof_flag).strip()
        args.exclude = safe_prompt("额外排除关键词（已默认排除流量/到期/官网节点，留空跳过）: ", "", eof_flag).strip()
        if run_mode == "3":
            args.dual = False
        else:
            args.dual = safe_prompt("是否双栈检测 IPv4+IPv6？(y/N): ", "N", eof_flag).strip().lower() == "y"
        if run_mode in ("2", "3"):
            sb_raw = safe_prompt("单节点测速下载大小 MB（1~200，默认 20）: ", "", eof_flag).strip()
            if sb_raw:
                if sb_raw.isdigit() and 1 <= int(sb_raw) <= 200:
                    args.speed_bytes = int(sb_raw)
                else:
                    print(f"[提示] 测速大小 '{sb_raw}' 无效或越界（1~200），已使用默认值 20 MB。")
                    args.speed_bytes = 20
            st_raw = safe_prompt("单节点测速超时秒数（3~120，默认 10）: ", "", eof_flag).strip()
            if st_raw:
                if st_raw.isdigit() and 3 <= int(st_raw) <= 120:
                    args.speed_timeout = int(st_raw)
                else:
                    print(f"[提示] 测速超时 '{st_raw}' 无效或越界（3~120），已使用默认值 10 秒。")
                    args.speed_timeout = 10
            sc_raw = safe_prompt("测速并发数（1~10，默认 2；300M 宽带推荐 2，测极限峰值填 1）: ", "", eof_flag).strip()
            if sc_raw:
                if sc_raw.isdigit() and 1 <= int(sc_raw) <= 10:
                    args.speed_concurrency = int(sc_raw)
                else:
                    print(f"[提示] 测速并发 '{sc_raw}' 无效或越界（1~10），已使用默认值 2。")
                    args.speed_concurrency = 2
        conc_raw = safe_prompt("并发数（默认 20）: ", "", eof_flag).strip()
        args.concurrency = int(conc_raw) if conc_raw.isdigit() and int(conc_raw) > 0 else 20
    elif args.stdin:
        print("请粘贴节点链接或 Clash YAML 内容；手动粘贴请先回车换行，再按 Ctrl+Z 并回车：")
        raw_content = sys.stdin.read()
        source_label = "stdin"
    elif args.input:
        raw_content = load_source_content(args.input, sub_proxy=args.sub_proxy)
        source_label = mask_url(args.input)
    else:
        parser.print_help()
        return 1

    # 严格校验测速参数边界
    if not (1 <= args.speed_bytes <= 200):
        print(f"[错误] --speed-bytes 必须在 1~200 之间，当前值：{args.speed_bytes}", file=sys.stderr)
        return 1
    if not (3 <= args.speed_timeout <= 120):
        print(f"[错误] --speed-timeout 必须在 3~120 之间，当前值：{args.speed_timeout}", file=sys.stderr)
        return 1
    if not (1 <= args.speed_concurrency <= 10):
        print(f"[错误] --speed-concurrency 必须在 1~10 之间，当前值：{args.speed_concurrency}", file=sys.stderr)
        return 1

    enable_speed = bool(args.speed or args.speed_only)
    skip_ip_meta = bool(args.speed_only)
    do_unlock = (not args.no_unlock) and (not args.speed_only)

    all_proxies, all_groups = parse_subscription_data(raw_content)
    if not all_proxies:
      print("[错误] 未解析到任何有效节点。请检查订阅 URL、YAML 格式或节点链接。", file=sys.stderr)
      return 1

    try:
      selected = filter_proxies(
          all_proxies,
          include_pat=args.include,
          exclude_pat=args.exclude,
          type_filter=args.type,
          use_default_exclude=not args.no_default_exclude,
          pick_spec=args.pick,
          limit=args.limit,
      )
    except ValueError as exc:
      print(f"[错误] {exc}", file=sys.stderr)
      return 1

    group_info = f"，策略组：{len(all_groups)} 个" if all_groups else ""
    print(f"已解析总节点：{len(all_proxies)} 个{group_info}，过滤后待测：{len(selected)} 个")
    if not selected:
        print("[提示] 过滤条件过严，没有匹配到节点。", file=sys.stderr)
        return 1

    if args.list:
        for i, p in enumerate(selected, start=1):
            endpoint = "direct" if str(p.get("type", "")).lower() == "direct" else f"{p.get('server')}:{p.get('port')}"
            dialer = str(p.get("dialer-proxy") or "").strip()
            chain_tag = f" [链式→{dialer}]" if dialer else ""
            print(f"{i:>3}. [{p.get('type', '?'):<9}] {p['name']} ({endpoint}){chain_tag}")
        return 0

    mihomo_path = Path(args.mihomo).expanduser()
    if not check_and_prepare_environment(
        mihomo_path,
        Path(args.output_dir),
        interactive=False,
        proxy_url=args.sub_proxy,
        check_mihomo=True,
        verbose=False,
    ):
        return 1

    # 自动解析并补全链式前置（dialer-proxy）依赖节点与策略组
    runtime_proxies, runtime_groups, dep_warnings = resolve_dialer_dependencies(
        selected, all_proxies, all_groups
    )
    selected_names = {str(p["name"]) for p in selected}
    extra_proxies = [p for p in runtime_proxies if str(p["name"]) not in selected_names]
    if extra_proxies or runtime_groups:
        print(
            f"已自动补全链式前置依赖：额外节点 {len(extra_proxies)} 个，策略组 {len(runtime_groups)} 个（仅对待测节点分配检测端口）"
        )
    for w in dep_warnings:
        print(f"[警告] {w}", file=sys.stderr)

    stacks = ["4", "6"] if args.dual else (["6"] if args.ipv6 else ["4"])
    enable_ipv6 = "6" in stacks
    ports = find_free_ports(len(selected))

    # 创建临时运行目录，退出后自动清理
    with tempfile.TemporaryDirectory(prefix="ipcheck_mihomo_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        cfg_path = tmp_path / "config.yaml"
        log_path = tmp_path / "mihomo.log"
        cfg = build_mihomo_config(
            selected,
            ports,
            enable_ipv6=enable_ipv6,
            extra_proxies=extra_proxies,
            proxy_groups=runtime_groups,
        )
        cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")

        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        proc: subprocess.Popen[bytes] | None = None
        results: list[dict[str, Any]] = []
        mihomo_log_content = ""
        try:
            with log_path.open("wb") as log_f:
                proc = subprocess.Popen(
                    [str(mihomo_path), "-f", str(cfg_path), "-d", str(tmp_path)],
                    stdout=log_f,
                    stderr=subprocess.STDOUT,
                    creationflags=creationflags,
                )

            if not wait_port_ready(ports[0], proc, timeout_s=15.0):
              err_tail = log_path.read_text(encoding="utf-8", errors="replace")[
                  -1200:
              ]
              print(
                  f"[错误] Mihomo 启动失败或端口未就绪。\n{err_tail}",
                  file=sys.stderr,
              )
              return 1

            print(f"Mihomo 已就绪（单实例隔离监听 {len(ports)} 个端口），并发={args.concurrency}，协议栈={','.join('IPv'+s for s in stacks)}...")

            tasks: list[tuple[int, dict[str, Any], int, str]] = []
            for idx, (proxy, port) in enumerate(zip(selected, ports), start=1):
                for st in stacks:
                    tasks.append((idx, proxy, port, st))

            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
                future_map = {
                    pool.submit(
                        check_one_node,
                        idx,
                        proxy,
                        port,
                        st,
                        do_unlock,
                        skip_ip_meta,
                    ): (idx, proxy["name"], st)
                    for idx, proxy, port, st in tasks
                }
                done_cnt = 0
                for fut in concurrent.futures.as_completed(future_map):
                    idx, name, st = future_map[fut]
                    done_cnt += 1
                    try:
                        res = fut.result()
                    except Exception as exc:
                        res = {
                            "index": idx, "name": name, "type": "-", "stack": f"IPv{st}",
                            "status": "FAIL", "latency_ms": None, "exit_ip": "", "country": "",
                            "city": "", "asn": "", "org": "", "ip_attr": "", "scamalytics": "N/A",
                            "netflix": "-", "disney": "-", "youtube": "-", "chatgpt": "-",
                            "claude": "-", "gemini": "-", "tiktok": "-", "reddit": "-",
                            "note": f"异常: {exc}",
                            **make_empty_speed_fields(),
                        }
                    results.append(res)
                    print(f"[{done_cnt}/{len(tasks)}] 完成 #{idx} {name} (IPv{st}) -> {res['status']} {res['exit_ip'] or res['note']}")

            # 第二阶段：下行测速（快失败 --connect-timeout=4 + 智能源偏好记忆 + 可调并发）
            if enable_speed:
                port_by_idx = {
                    idx: port for idx, (_, port) in enumerate(zip(selected, ports), start=1)
                }
                name_by_idx = {
                    idx: proxy["name"] for idx, proxy in enumerate(selected, start=1)
                }
                rows_by_idx: dict[int, list[dict[str, Any]]] = {}
                for r in results:
                    rows_by_idx.setdefault(int(r["index"]), []).append(r)

                ok_indices: list[int] = []
                for idx in sorted(rows_by_idx.keys()):
                    node_rows = rows_by_idx[idx]
                    if any(r["status"] == "OK" for r in node_rows):
                        ok_indices.append(idx)
                    else:
                        for r in node_rows:
                            r["speed_status"] = "SKIP"
                            r["speed_note"] = "连通失败跳过"

                if ok_indices:
                    eff_sc = min(args.speed_concurrency, len(ok_indices))
                    mode_desc = (
                        "严格串行"
                        if eff_sc == 1
                        else f"并发={eff_sc}（测极限峰值可用 --speed-concurrency 1）"
                    )
                    print(
                        f"\n开始下行测速（共 {len(ok_indices)} 个可用节点，单节点 {args.speed_bytes}MB，"
                        f"超时 {args.speed_timeout}s，{mode_desc}）..."
                    )
                    source_tracker = SpeedSourceTracker()

                    def _apply_speed_result(idx: int, sp: dict[str, Any]) -> None:
                        node_rows = rows_by_idx[idx]
                        ok_rows = [r for r in node_rows if r["status"] == "OK"]
                        is_multi_ok_stack = len(ok_rows) > 1
                        for r in node_rows:
                            if r["status"] == "OK":
                                r.update(sp)
                                if is_multi_ok_stack and sp["speed_status"] in ("OK", "PARTIAL"):
                                    prev_note = r.get("speed_note") or ""
                                    r["speed_note"] = f"{prev_note} / 双栈共用".strip(" /")
                            else:
                                # 失败协议栈不继承成功栈的测速结果，避免报表误导
                                r["speed_status"] = "SKIP"
                                r["speed_note"] = "该栈连通失败跳过"

                    def _run_one_speed(idx: int) -> dict[str, Any]:
                        return measure_node_speed(
                            port_by_idx[idx],
                            speed_bytes_mb=args.speed_bytes,
                            timeout=args.speed_timeout,
                            custom_url=args.speed_url,
                            source_tracker=source_tracker,
                        )

                    if eff_sc == 1:
                        for i, idx in enumerate(ok_indices, start=1):
                            node_name = name_by_idx.get(idx, str(idx))
                            try:
                                sp = _run_one_speed(idx)
                            except Exception as exc:
                                sp = make_empty_speed_fields()
                                sp["speed_status"] = "FAIL"
                                sp["speed_note"] = f"异常:{exc}"
                            _apply_speed_result(idx, sp)
                            print(
                                f"[测速 {i}/{len(ok_indices)}] #{idx} {node_name} -> "
                                f"{format_speed_text(sp)} [{sp.get('speed_source') or '-'}]"
                            )
                    else:
                        done_spd = 0
                        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_sc) as spd_pool:
                            spd_futs = {
                                spd_pool.submit(_run_one_speed, idx): idx
                                for idx in ok_indices
                            }
                            for fut in concurrent.futures.as_completed(spd_futs):
                                idx = spd_futs[fut]
                                node_name = name_by_idx.get(idx, str(idx))
                                done_spd += 1
                                try:
                                    sp = fut.result()
                                except Exception as exc:
                                    sp = make_empty_speed_fields()
                                    sp["speed_status"] = "FAIL"
                                    sp["speed_note"] = f"异常:{exc}"
                                _apply_speed_result(idx, sp)
                                print(
                                    f"[测速 {done_spd}/{len(ok_indices)}] #{idx} {node_name} -> "
                                    f"{format_speed_text(sp)} [{sp.get('speed_source') or '-'}]"
                                )

        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if log_path.is_file():
                mihomo_log_content = log_path.read_text(encoding="utf-8", errors="replace")

    results.sort(key=lambda x: (x["index"], x["stack"]))
    print_console_table(results, show_speed=enable_speed, speed_only=skip_ip_meta)

    saved = save_reports(results, Path(args.output_dir), source_label, show_speed=enable_speed)
    fail_cnt = sum(1 for r in results if r["status"] != "OK")
    if fail_cnt > 0 and fail_cnt * 2 >= len(results) and mihomo_log_content.strip():
        dbg_log = saved["html"].with_suffix(".mihomo.log")
        dbg_log.write_text(mihomo_log_content[-12000:], encoding="utf-8")
        saved["log"] = dbg_log
        print("\n[提示] 超过半数节点检测失败，已导出 Mihomo 日志尾段供排查（最多 15 行）：")
        for line in mihomo_log_content.strip().splitlines()[-15:]:
            print("  " + line)
    print("\n=== 报告已导出 ===")
    for k, p in saved.items():
        print(f"  {k.upper():<4}: {p}")
    return 0


if __name__ == "__main__":
    rc = 1
    try:
        rc = int(main())
    except KeyboardInterrupt:
        print("\n[提示] 用户已取消。", file=sys.stderr)
        rc = 130
    except Exception as exc:
        print(f"\n[运行出错] {exc}", file=sys.stderr)
        rc = 1
    if "--interactive" in sys.argv:
        if rc != 0:
            print(f"\n[退出码: {rc}]")
        print("\n请按任意键退出...", end="", flush=True)
    raise SystemExit(rc)
