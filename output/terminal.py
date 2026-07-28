"""终端格式化输出"""
from core.evidence import ScanResult, Verification


class TerminalOutput:
    def render(self, result: ScanResult, args=None):
        if not result:
            return

        profile = result.profile
        print()
        print("vuln-verify — 证据链驱动漏洞验证")
        print(f"目标: {result.target}")
        print("─" * 50)

        # 指纹摘要
        parts = []
        if profile.server:
            parts.append(f"Server: {profile.server}")
        if profile.framework:
            parts.append(f"框架: {', '.join(profile.framework[:3])}")
        if profile.open_ports:
            parts.append(f"开放端口: {','.join(str(p) for p in profile.open_ports[:5])}")
        if parts:
            print(f"[指纹] {' | '.join(parts)}")
        print()

        # 漏洞发现
        if result.findings:
            print(f"[!] 发现 {len(result.findings)} 个漏洞:")
            for v in result.findings:
                self._render_verification(v)
        else:
            print("[安全] 未发现漏洞")
            if result.matched_plugins > 0:
                print(f"   ({result.matched_plugins}/{result.total_plugins} 个插件匹配目标指纹)")

        # 汇总
        print()
        print("─" * 50)
        print(f"插件总数: {result.total_plugins} | 匹配: {result.matched_plugins} | 确认漏洞: {result.vulnerable_plugins}")
        print()

    def _render_verification(self, v: Verification):
        sev_colors = {
            "critical": "!!",
            "high": "! ",
            "medium": "~ ",
            "low": "? ",
        }
        tag = sev_colors.get(v.severity, "? ")
        print(f"\n  [{tag}] {v.title}")
        print(f"  严重程度: {v.severity.upper()} | 置信度: {v.confidence:.0%}")

        for ev in v.evidences:
            print(f"\n    → {ev.step}: {ev.description}")
            if ev.detail and len(ev.detail) < 300:
                print(f"      输出: {ev.detail[:200]}")
            elif ev.detail:
                print(f"      输出: {ev.detail[:200]}...")
            if ev.curl_command:
                print(f"      命令: {ev.curl_command[:120]}")
            if ev.screenshot_hint:
                print(f"      截图提示: {ev.screenshot_hint}")
