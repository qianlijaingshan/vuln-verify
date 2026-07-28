"""证据链模型 - 统一的数据结构"""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Evidence:
    """一条证据"""
    step: str                  # 指纹/探测/验证/利用
    description: str           # 这一步做了什么
    detail: str                # 详细输出
    curl_command: str = ""     # 可复现的 curl 命令
    screenshot_hint: str = ""  # 截图提示（可选）


@dataclass
class Verification:
    """一次漏洞验证的结果"""
    plugin_name: str
    severity: str               # critical/high/medium/low
    title: str                  # 漏洞标题
    vulnerable: bool
    confidence: float = 0.0     # 0.0 - 1.0
    evidences: list[Evidence] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class TargetProfile:
    """目标指纹信息"""
    url: str
    status_code: int = 0
    server: str = ""
    title: str = ""
    framework: list = field(default_factory=list)
    cms: list = field(default_factory=list)
    language: str = ""
    os_hint: str = ""
    open_ports: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    favicon_hash: str = ""


@dataclass
class ScanResult:
    """一次扫描的结果"""
    target: str
    profile: Optional[TargetProfile] = None
    findings: list[Verification] = field(default_factory=list)
    total_plugins: int = 0
    matched_plugins: int = 0
    vulnerable_plugins: int = 0
