"""引擎核心 - 编排扫描流程"""
import os
import sys
from .evidence import ScanResult, Verification, Evidence
from .fingerprinter import Fingerprinter


class Engine:
    def __init__(self, plugins, timeout=10, exploit=False, cmd="id"):
        self.plugins = plugins
        self.timeout = timeout
        self.exploit = exploit
        self.cmd = cmd
        self.fingerprinter = Fingerprinter(timeout=timeout)
        self.results = []

    def run(self, target: str) -> ScanResult:
        result = ScanResult(target=target, total_plugins=len(self.plugins))

        # 阶段1: 指纹识别
        profile = self.fingerprinter.identify(target)
        result.profile = profile

        # 阶段2: 插件匹配与验证
        for plugin in self.plugins:
            # 检查插件是否需要该目标
            if not self._plugin_matches(plugin, profile):
                continue

            result.matched_plugins += 1

            # check() - 快速探测
            check_result = plugin.check(target, profile)
            if not check_result or not check_result.vulnerable:
                continue

            # verify() - 验证
            verify_result = plugin.verify(target, profile)
            if verify_result and verify_result.vulnerable:
                v = Verification(
                    plugin_name=plugin.name,
                    severity=plugin.severity,
                    title=plugin.description,
                    vulnerable=True,
                    confidence=verify_result.confidence,
                )
                # 构建证据链
                v.evidences.append(Evidence(
                    step="指纹",
                    description=check_result.reason,
                    detail=check_result.detail,
                ))
                v.evidences.append(Evidence(
                    step="验证",
                    description="payload 执行结果",
                    detail=verify_result.response,
                    curl_command=verify_result.curl_command,
                    screenshot_hint=verify_result.screenshot_hint,
                ))
                result.findings.append(v)

                # exploit() - 利用
                if self.exploit and plugin.can_exploit:
                    exploit_result = plugin.exploit(target, self.cmd)
                    if exploit_result:
                        v.evidences.append(Evidence(
                            step="利用",
                            description=f"命令: {self.cmd}",
                            detail=exploit_result.output,
                            curl_command=exploit_result.curl_command,
                        ))

        result.vulnerable_plugins = len(result.findings)
        self.results.append(result)
        return result

    def _plugin_matches(self, plugin, profile) -> bool:
        """检查插件是否匹配目标指纹"""
        # 优先使用 keywords/ports（新字段）
        keywords = getattr(plugin, 'keywords', []) or []
        ports = getattr(plugin, 'ports', []) or []
        # 兼容旧 fingerprints 字段
        if not keywords and not ports:
            if hasattr(plugin, 'fingerprints') and plugin.fingerprints:
                for fp in plugin.fingerprints:
                    if isinstance(fp, str):
                        keywords.append(fp)
                    elif isinstance(fp, int):
                        ports.append(fp)
        if not keywords and not ports:
            return True  # 无指纹条件，默认匹配

        # 匹配 Server 头/框架名
        for kw in keywords:
            if profile.server and kw.lower() in profile.server.lower():
                return True
            for fw in profile.framework:
                if kw.lower() in fw.lower():
                    return True

        # 匹配开放端口
        for port in ports:
            if port in profile.open_ports:
                return True

        return False