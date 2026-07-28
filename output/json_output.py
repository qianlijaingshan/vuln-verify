"""JSON 输出 - 供 Agent 消费"""
import json
from core.evidence import ScanResult


class JSONOutput:
    def render(self, result: ScanResult, args=None):
        if not result:
            return
        profile = result.profile

        data = {
            "target": result.target,
            "profile": {
                "server": profile.server,
                "framework": profile.framework[:5],
                "open_ports": profile.open_ports,
            },
            "findings": [],
        }
        for v in result.findings:
            finding = {
                "plugin": v.plugin_name,
                "severity": v.severity,
                "title": v.title,
                "confidence": v.confidence,
                "evidence": [
                    {"step": e.step, "desc": e.description,
                     "detail": e.detail[:300], "curl": e.curl_command}
                    for e in v.evidences
                ],
            }
            data["findings"].append(finding)

        print(json.dumps(data, ensure_ascii=False, indent=2))
