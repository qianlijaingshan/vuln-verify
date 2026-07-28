"""
插件模板 - 复制此文件到 plugins/ 目录后修改

用法:
  1. 复制为 plugins/your_plugin_name.py
  2. 修改类名、name、fingerprints、severity
  3. 实现 check() 和 verify()
  4. 重启引擎自动加载
"""
from plugins.base import BasePlugin, CheckResult, VerifyResult


class YourPlugin(BasePlugin):
    # === 必填字段 ===
    name = "your_plugin"                    # 插件标识，--plugin 参数用
    description = "描述你的插件检测什么漏洞"  # 人类可读描述
    keywords = ["keyword"]                  # 匹配条件：Server头/框架名关键词
    ports = []                              # 匹配条件：开放端口号（如 [3306]）
    severity = "high"                       # critical / high / medium / low
    can_exploit = False                     # 是否支持 exploit 模式

    # === check() - 快速探测 ===
    # 这里不做攻击，只判断"值不值得继续验证"
    def check(self, target, profile):
        # target:     目标 URL, e.g. "http://10.0.0.1:8080"
        # profile:    指纹信息，包含 server/framework/open_ports
        # profile.server     -> "Apache/2.4.57"
        # profile.framework  -> ["ThinkPHP", "Shiro"]
        # profile.open_ports -> [8080, 3306]

        # 示例：检测路径是否存在
        # import urllib.request
        # try:
        #     resp = urllib.request.urlopen(target + "/path", timeout=5)
        #     if resp.status == 200:
        #         return CheckResult(vulnerable=True, confidence=0.6,
        #                            reason="/path 返回 200")
        # except:
        #     pass

        return CheckResult(vulnerable=False)

    # === verify() - 验证漏洞 ===
    # 这里打 payload，返回可复现的证据
    def verify(self, target, profile):
        # 示例：发送 payload 并返回 curl 命令
        # import urllib.request
        # resp = urllib.request.urlopen(target + "/vulnerable", timeout=5)
        # body = resp.read().decode()
        # if "expected_output" in body:
        #     return VerifyResult(
        #         vulnerable=True,
        #         curl_command="curl -s 'http://target/vulnerable'",
        #         response=body.strip()[:300],
        #     )

        return VerifyResult(vulnerable=False)

    # === exploit() - 利用漏洞（可选）===
    # 仅在 --exploit 模式下调用，需 can_exploit = True
    # def exploit(self, target, cmd):
    #     ...
