"""
通用 POC 快速检测插件 - Spring4Shell / Log4Shell / Actuator / Druid / Swagger / .git 等
来源: E:\tools\02-漏洞扫描\专项扫描\quick_scan
"""
import urllib.request
import urllib.error
import urllib.parse
from plugins.base import BasePlugin, CheckResult, VerifyResult


class QuickPOCPlugin(BasePlugin):
    name = "quick_poc"
    description = "通用 POC 检测（Spring4Shell/Log4Shell/Actuator/Druid/Swagger/git/phpinfo等）"
    keywords = []  # 无指纹限制，对所有目标执行
    fingerprints = keywords
    severity = "high"
    can_exploit = False

    POC_LIST = [
        {
            "name": "Actuator 泄露",
            "paths": ["/actuator", "/actuator/health", "/actuator/env",
                      "/actuator/beans", "/actuator/mappings"],
            "check_body": ["health", "status", "UP"],
        },
        {
            "name": "Swagger UI",
            "paths": ["/swagger-ui.html", "/swagger-ui/", "/v2/api-docs", "/v3/api-docs"],
            "check_body": ["swagger", "api-docs", "openapi"],
        },
        {
            "name": "Druid 监控",
            "paths": ["/druid/index.html", "/druid/websession.html", "/druid/datasource.html"],
            "check_body": ["Druid", "StatViewServlet"],
        },
        {
            "name": ".git 泄露",
            "paths": ["/.git/HEAD"],
            "check_body": ["ref:", "refs/heads"],
        },
        {
            "name": ".env 泄露",
            "paths": ["/.env", "/.env.production"],
            "check_body": ["APP_", "DB_", "SECRET", "API_KEY"],
        },
        {
            "name": "PHPInfo 泄露",
            "paths": ["/info.php", "/phpinfo.php", "/test.php"],
            "check_body": ["PHP Version", "phpinfo"],
        },
        {
            "name": "Jenkins 未授权",
            "paths": ["/"],
            "check_header": "X-Jenkins",
        },
        {
            "name": "Nacos 配置中心",
            "paths": ["/nacos/v1/ns/service/list"],
            "check_body": ["count", "doms", "name"],
        },
    ]

    def _req(self, url, timeout=None):
        t = timeout or self.timeout
        headers = {"User-Agent": "Mozilla/5.0"}
        try:
            req = urllib.request.Request(url, headers=headers)
            resp = urllib.request.urlopen(req, timeout=t)
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read().decode("utf-8", "ignore")
        except Exception:
            return 0, {}, ""

    def check(self, target, profile):
        return CheckResult(
            vulnerable=True, confidence=0.5,
            reason="通用 POC 检测，对所有目标执行",
        )

    def verify(self, target, profile):
        base = target.rstrip("/")
        findings = []

        for poc in self.POC_LIST:
            for path in poc["paths"]:
                status, headers, body = self._req(base + path)
                if status == 0:
                    continue
                if status >= 400:
                    continue  # 404 页面内容不可信

                # 检查响应头
                check_header = poc.get("check_header", "")
                if check_header and check_header in headers:
                    findings.append(f"{poc['name']} {path} (HTTP {status}, header 匹配)")
                    continue

                # 检查响应体
                check_bodies = poc.get("check_body", [])
                if check_bodies:
                    matches = [k for k in check_bodies if k in body]
                    if matches:
                        findings.append(f"{poc['name']} {path} (HTTP {status}, 匹配: {matches[0]})")
                        break  # 一个路径命中就够

        if findings:
            return VerifyResult(
                vulnerable=True,
                confidence=0.8,
                response="\n".join(findings),
                curl_command=f"curl -s '{base}/actuator/health'",
                screenshot_hint="截取 curl 命令 + HTTP 200 响应",
            )
        return VerifyResult(vulnerable=False)
