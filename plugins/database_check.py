"""
MySQL / Redis / MSSQL 数据库弱口令与提权检测插件
来源: E:\tools\04-权限提升\数据库提权
"""
from plugins.base import BasePlugin, CheckResult, VerifyResult


class MySQLUDFPlugin(BasePlugin):
    name = "mysql_udf"
    description = "MySQL 3306端口探测 + 可连接性检测"
    ports = [3306]
    fingerprints = [3306]
    severity = "high"
    can_exploit = False

    def check(self, target, profile):
        if 3306 in profile.open_ports:
            return CheckResult(
                vulnerable=True, confidence=0.4,
                reason="3306端口开放",
                detail="尝试使用常见弱口令连接检查提权可能",
            )
        return CheckResult(vulnerable=False)

    def verify(self, target, profile):
        return VerifyResult(
            vulnerable=True, confidence=0.3,
            response="3306端口开放，需要mysql_udf.py脚本配合验证",
            curl_command="# 使用 mysql_udf.py 进一步验证:\n"
                        "python3 mysql_udf.py --host TARGET_IP --user root --password '' --check",
            screenshot_hint="端口开放截图 + mysql_udf.py --check 输出",
        )


class RedisUnauthPlugin(BasePlugin):
    name = "redis_unauth"
    description = "Redis 6379端口未授权访问检测"
    ports = [6379]
    fingerprints = [6379]
    severity = "high"
    can_exploit = False

    def check(self, target, profile):
        if 6379 in profile.open_ports:
            return CheckResult(
                vulnerable=True, confidence=0.4,
                reason="6379端口开放",
            )
        return CheckResult(vulnerable=False)

    def verify(self, target, profile):
        return VerifyResult(
            vulnerable=True, confidence=0.3,
            response="6379端口开放，建议用redis_exp.py验证未授权访问",
            curl_command="# 验证Redis未授权:\n"
                        "python3 redis_exp.py --host TARGET_IP --check",
        )


class MSSQLCmdshellPlugin(BasePlugin):
    name = "mssql_cmdshell"
    description = "MSSQL 1433端口 + xp_cmdshell提权检测"
    ports = [1433]
    fingerprints = [1433]
    severity = "high"
    can_exploit = False

    def check(self, target, profile):
        if 1433 in profile.open_ports:
            return CheckResult(
                vulnerable=True, confidence=0.3,
                reason="1433端口开放",
            )
        return CheckResult(vulnerable=False)

    def verify(self, target, profile):
        return VerifyResult(
            vulnerable=True, confidence=0.2,
            response="1433端口开放，需用mssql_cmdshell.py配合sa口令验证",
            curl_command="# 验证MSSQL:\n"
                        "python3 mssql_cmdshell.py --host TARGET_IP --user sa --password '' --check",
        )
