     1|# vuln-verify
     2|
     3|证据链驱动的漏洞验证引擎。不是第十一个扫描器——每个发现附带一条 curl 命令，终端跑一遍就能复现。
     4|
     5|## 一句话原理
     6|
     7|```
     8|普通扫描器：  "目标可能存 CVE-2024-xxx (置信度: 低)"
     9|vuln-verify： "curl -s 'http://target/shell.jsp' → 输出 uid=33(www-data)"
    10|```
    11|
    12|输出 curl 命令而不是风险等级，每个漏洞的证据链都可复现、可证伪。
    13|
    14|## 快速开始
    15|
    16|```bash
    17|# 克隆后无需安装依赖（仅用 Python 标准库）
    18|python3 vuln_verify.py http://target:8080
    19|
    20|# 查看自带 7 个插件
    21|python3 vuln_verify.py --list
    22|```
    23|
    24|## 功能特性
    25|
    26|- **指纹先行** — 先识别目标技术栈，再选对应插件，避免盲目打 payload
    27|- **三阶段渐进** — `check()` 只探测不打 payload → `verify()` 验证并带回 curl 证据 → `exploit()` 利用（默认关闭）
    28|- **证据链输出** — 每个发现附带 curl 命令、预期响应、截图指引
    29|- **JSON 输出** — `-o json` 供 AI Agent 消费，零解析成本
    30|- **零配置添加插件** — 写一个 .py 文件扔 `plugins/` 目录，自动加载
    31|
    32|## 用法
    33|
    34|```bash
    35|# 单目标全扫描
    36|python3 vuln_verify.py http://target:8080
    37|
    38|# 查看插件列表
    39|python3 vuln_verify.py --list
    40|
    41|# 只运行特定插件
    42|python3 vuln_verify.py http://target --plugin thinkphp_rce
    43|
    44|# JSON 输出（供 Agent 消费）
    45|python3 vuln_verify.py http://target -o json
    46|
    47|# 批量扫描
    48|python3 vuln_verify.py -f targets.txt
    49|
    50|# 启用利用模式（默认只验证不利用）
    51|python3 vuln_verify.py http://target --exploit --cmd whoami
    52|```
    53|
    54|## 自带 7 个插件
    55|
    56|| 文件 | 插件名 | 检测内容 | 指纹条件 | 严重程度 |
    57||------|--------|---------|---------|---------|
    58|| `thinkphp_rce.py` | thinkphp_rce | ThinkPHP 5.x RCE（5 个 payload 变体） | ThinkPHP 特征 | critical |
    59|| `shiro_check.py` | shiro_check | Apache Shiro 检测 + 默认密钥爆破 | Set-Cookie: rememberMe | critical |
    60|| `middleware_check.py` | middleware_check | Tomcat/JBoss/WebLogic 管理接口探测 | Server 头关键词 | high |
    61|| `quick_poc.py` | quick_poc | Actuator / Druid / Swagger / .git / .env 等泄露 | 无限制 | high |
    62|| `database_check.py` | mysql_udf | MySQL 3306 端口开放检测 | 3306 | high |
    63|| `database_check.py` | redis_unauth | Redis 6379 端口开放检测 | 6379 | high |
    64|| `database_check.py` | mssql_cmdshell | MSSQL 1433 端口开放检测 | 1433 | high |
    65|
    66|## 架构
    67|
    68|```
    69|输入目标 → 指纹识别 → 插件匹配 → check(探测) → verify(验证) → 证据链输出
    70|                                                    ↓
    71|                                           curl 命令 + 预期响应
    72|```
    73|
    74|### 指纹识别（Fingerprinter）
    75|
    76|先于插件执行，统一收集目标的公开信息：
    77|
    78|- HTTP 响应头（Server、X-Powered-By）
    79|- Body 关键词（ThinkPHP、Swagger、Druid 等框架指纹）
    80|- 常见管理路径探测（/manager/html、/actuator/health、/.git/HEAD 等）
    81|- 端口扫描（3306 MySQL、6379 Redis、1433 MSSQL 等）
    82|
    83|所有探测对目标无副作用，不打 payload。
    84|
    85|### 插件系统（Plugin System）
    86|
    87|每个漏洞对应一个插件，继承 BasePlugin，实现三个方法：
    88|
    89|```python
    90|class BasePlugin:
    91|    fingerprints = ["keyword"]  # 匹配条件——框架名、Server头关键词、端口号
    92|
    93|    def check(self, target, profile) -> CheckResult:
    94|        """快速探测：目标是否存在漏洞特征。不打 payload。"""
    95|
    96|    def verify(self, target, profile) -> VerifyResult:
    97|        """验证漏洞：打 payload，返回 curl 命令 + 响应。"""
    98|
    99|    def exploit(self, target, cmd) -> ExploitResult:
   100|        """利用漏洞：执行命令（需 --exploit 开启）。"""
   101|```
   102|
   103|### 引擎编排（Engine Core）
   104|
   105|对每个目标按顺序执行：
   106|
   107|1. 指纹识别 → 生成 TargetProfile
   108|2. 遍历插件列表，指纹匹配 → 过滤不匹配的插件
   109|3. 对匹配的插件依次调用 check → verify → exploit（可选）
   110|4. 收集证据链 → 格式化输出（终端/JSON）
   111|
   112|## 编写新插件
   113|
   114|复制 `plugin_template.py` 为 `plugins/your_plugin.py`，修改以下内容：
   115|
   116|```python
   117|from plugins.base import BasePlugin, CheckResult, VerifyResult
   118|
   119|class YourPlugin(BasePlugin):
   120|    name = "your_plugin"
   121|    description = "描述你检测的漏洞"
   122|    fingerprints = ["keyword"]   # 匹配条件
   123|    severity = "high"            # critical / high / medium / low
   124|
   125|    def check(self, target, profile):
   126|        # 快速探测，不打 payload
   127|        return CheckResult(vulnerable=True, confidence=0.5,
   128|                           reason="特征匹配")
   129|
   130|    def verify(self, target, profile):
   131|        # 验证漏洞，附带 curl 命令
   132|        return VerifyResult(
   133|            vulnerable=True,
   134|            curl_command="curl -s 'http://target/path'",
   135|            response="漏洞证据"
   136|        )
   137|```
   138|
   139|没有注册步骤，不需要修改配置文件。写完后 `python3 vuln_verify.py --list` 就能看到新插件。
   140|
   141|### 写插件的注意事项
   142|
   143|- **check 不要打 payload** — check 应该无副作用。发一个无害的 GET 请求就够了。
   144|- **verify 必须附带 curl 命令** — curl_command 是证据链的核心，必须保证读者在终端能复现。
   145|- **指纹匹配不要写死版本号** — 用产品家族名（`["tomcat", "jboss"]`）而不是具体版本（`["Apache 2.4.49"]`）。
   146|- **用唯一标记验证 RCE** — `echo VULN_VERIFY_OK` 比直接 `id` 更安全，避免缓存干扰。
   147|- **不要 eval 用户输入** — payload 中的 cmd 参数务必转义，防止恶意目标反打。
   148|
   149|## 输出示例
   150|
   151|### 终端模式（默认）
   152|
   153|```bash
   154|$ python3 vuln_verify.py http://target:8080
   155|
   156|vuln-verify — 证据链驱动漏洞验证
   157|目标: http://target:8080
   158|──────────────────────────────────────────────────
   159|[指纹] Server: Apache/2.4.57 | 框架: ThinkPHP | 开放端口: 8080,3306
   160|
   161|[!] 发现 1 个漏洞:
   162|
   163|  [!!] ThinkPHP 5.x RCE
   164|  严重程度: CRITICAL | 置信度: 95%
   165|
   166|    → 指纹: /thinkphp/logo.png 返回 HTTP 200
   167|
   168|    → 验证: payload 执行结果
   169|       curl -s 'http://target/index.php?s=captcha'
   170|       输出: uid=33(www-data) VULN_VERIFY_OK
   171|
   172|──────────────────────────────────────────────────
   173|插件总数: 7 | 匹配: 1 | 确认漏洞: 1
   174|```
   175|
   176|### JSON 模式（供 Agent 消费）
   177|
   178|```bash
   179|python3 vuln_verify.py http://target -o json
   180|```
   181|
   182|输出结构化 JSON，包含 target、profile（指纹）、findings（证据链）。Agent 直接读取 findings[0].evidence[0].curl 即可执行。
   183|
   184|## 对比：vuln-verify vs 传统扫描器
   185|
   186|| 特性 | nuclei / goby | vuln-verify |
   187||------|-------------|-------------|
   188|| 验证方式 | 特征匹配 → 告警 | 指纹 → check → verify → 证据链 |
   189|| 输出 | 风险等级 + 版本号 | curl 命令 + 预期响应（可复现） |
   190|| 插件开发 | YAML 模板（声明式） | Python 类（命令式，支持条件分支） |
   191|| 指纹识别 | 模板自带 | 引擎统一先执行 |
   192|| AI Agent 友好 | JSON 输出需额外解析 | JSON 含 curl_command 字段，直接执行 |
   193|| 第三方依赖 | nuclei 需 Go 运行时 | 纯 Python 标准库 |
   194|
   195|## 后续计划
   196|
   197|- f**avicon hash 指纹识别** — 提升框架识别准确率
   198|- **插件 match_level** — 区分"必须精确匹配才执行"和"可以尝试"的插件
   199|- **批量并发扫描** — 支持多目标并行
   200|- **nuclei YAML 转译** — 自动将 nuclei 模板转成 vuln-verify 插件
   201|- **BurpSuite 被动验证** — 从代理流量中提取目标自动验证
   202|