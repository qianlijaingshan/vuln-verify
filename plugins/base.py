"""插件基类 - 所有插件必须继承此类"""


class CheckResult:
    def __init__(self, vulnerable=False, confidence=0.0, reason="", detail=""):
        self.vulnerable = vulnerable
        self.confidence = confidence
        self.reason = reason
        self.detail = detail

    def to_dict(self):
        return {
            "vulnerable": self.vulnerable,
            "confidence": self.confidence,
            "reason": self.reason,
            "detail": self.detail,
        }


class VerifyResult:
    def __init__(self, vulnerable=False, confidence=0.0,
                 response="", curl_command="", screenshot_hint=""):
        self.vulnerable = vulnerable
        self.confidence = confidence
        self.response = response
        self.curl_command = curl_command
        self.screenshot_hint = screenshot_hint

    def to_dict(self):
        return {
            "vulnerable": self.vulnerable,
            "confidence": self.confidence,
            "response": self.response[:500],
            "curl_command": self.curl_command,
            "screenshot_hint": self.screenshot_hint,
        }


class ExploitResult:
    def __init__(self, success=False, output="", curl_command=""):
        self.success = success
        self.output = output
        self.curl_command = curl_command

    def to_dict(self):
        return {
            "success": self.success,
            "output": self.output[:500],
            "curl_command": self.curl_command,
        }


class BasePlugin:
    name = ""
    description = ""
    fingerprints = []   # 匹配的指纹关键词或端口号
    keywords = []     # 推荐：匹配 Server header / 框架名关键词
    ports = []         # 推荐：匹配开放端口号
    severity = "medium" # critical/high/medium/low
    can_exploit = False
    timeout = 10

    def check(self, target, profile):
        """快速探测 - 返回 CheckResult"""
        raise NotImplementedError

    def verify(self, target, profile):
        """验证漏洞 - 返回 VerifyResult"""
        raise NotImplementedError

    def exploit(self, target, cmd):
        """利用漏洞 - 返回 ExploitResult"""
        raise NotImplementedError