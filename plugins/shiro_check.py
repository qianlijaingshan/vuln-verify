"""
Shiro 检测插件 - rememberMe 特征 + 密钥爆破
来源: E:\tools\03-漏洞利用\CMS与框架\shiro_exp
"""
import urllib.request
import urllib.error
import base64
from plugins.base import BasePlugin, CheckResult, VerifyResult

DEFAULT_KEYS = [
    "kPH+bIxk5D2deZiIxcaaaA==",
    "2AvVhdsgUs0FSA3SDFAdag==",
    "4AvVhmFLUs0KTA3Kprsdag==",
    "3AvVhmFLUs0KTA3Kprsdag==",
    "wGiHplamyXlVB11UXWol8g==",
    "Z3VucgVou3g5W/oraZmw2Q==",
    "L7RioU0u4eR3gI/GnVjFaw==",
    "6ZmI6I2j5Y+R5aSn5ZOlAA==",
    "fCq+/xW488hMTjvyGpzJ6Q==",
    "r0e3H8n0j5L60vYdGW/m6g==",
]


class ShiroCheckPlugin(BasePlugin):
    name = "shiro_check"
    description = "Apache Shiro 检测 + 密钥爆破"
    keywords = ["Shiro", "rememberMe"]
    fingerprints = keywords
    severity = "critical"
    can_exploit = False

    def _req(self, url, cookie="", timeout=None):
        t = timeout or self.timeout
        headers = {
            "User-Agent": "Mozilla/5.0",
            "Cookie": cookie or "rememberMe=1",
        }
        try:
            req = urllib.request.Request(url, headers=headers)
            resp = urllib.request.urlopen(req, timeout=t)
            return resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers)
        except Exception:
            return 0, {}

    def check(self, target, profile):
        """Shiro 特征：rememberMe=deleteMe"""
        for fw in profile.framework:
            if "Shiro" in fw or "rememberMe" in fw:
                return CheckResult(
                    vulnerable=True, confidence=0.9,
                    reason="Profile 已识别 Shiro",
                )
        status, headers = self._req(target.rstrip("/"), "rememberMe=1")
        set_cookie = headers.get("Set-Cookie", "") + headers.get("set-cookie", "")
        if "rememberMe=deleteMe" in set_cookie:
            return CheckResult(
                vulnerable=True, confidence=0.9,
                reason="Set-Cookie: rememberMe=deleteMe",
                detail=f"HTTP {status}, Server: {headers.get('Server', '')}",
            )
        return CheckResult(vulnerable=False)

    def verify(self, target, profile):
        base = target.rstrip("/")
        test_token = base64.b64encode(b"A" * 128).decode()
        for key in DEFAULT_KEYS[:10]:
            cookie = f"rememberMe={test_token}; rememberMeCookieVersion=1;"
            status, headers = self._req(base, cookie)
            set_cookie = headers.get("Set-Cookie", "")
            if "rememberMe=deleteMe" not in set_cookie and status != 0:
                return VerifyResult(
                    vulnerable=True,
                    confidence=0.7,
                    response=f"密钥 {key}: HTTP {status}, 无 deleteMe → 可能解密成功",
                    curl_command=f"curl -s -v '{base}' -H 'Cookie: rememberMe={test_token[:30]}...' 2>&1 | grep -i 'Set-Cookie'",
                    screenshot_hint="截取 curl -v 的输出，标注 Set-Cookie 行",
                )
            if status == 500:
                return VerifyResult(
                    vulnerable=True,
                    confidence=0.6,
                    response=f"密钥 {key}: HTTP 500 → 解密可能成功但反序列化失败",
                    curl_command=f"curl -s -o /dev/null -w '%{{http_code}}' '{base}' -H 'Cookie: rememberMe={test_token[:30]}...'",
                )
        return VerifyResult(vulnerable=False)
