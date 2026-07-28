#!/usr/bin/env python3
"""
vuln-verify: 证据链驱动的漏洞验证引擎 v0.1

用法:
  # 单目标全扫描
  python3 vuln_verify.py http://10.0.0.1:8080

  # 多目标
  python3 vuln_verify.py -f targets.txt

  # 仅验证特定插件
  python3 vuln_verify.py http://10.0.0.1:8080 --plugin thinkphp_rce

  # 输出 JSON（供 Agent 消费）
  python3 vuln_verify.py http://10.0.0.1:8080 -o json

  # 启用利用模式
  python3 vuln_verify.py http://10.0.0.1:8080 --exploit --cmd whoami
"""
import sys
import os
import argparse
from core.engine import Engine
from core.plugin_loader import PluginLoader
from output.terminal import TerminalOutput
from output.json_output import JSONOutput


def main():
    parser = argparse.ArgumentParser(
        description="vuln-verify: 证据链驱动的漏洞验证引擎",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n  vuln_verify.py http://target:8080\n  vuln_verify.py -f targets.txt -o json"
    )
    parser.add_argument("target", nargs="?", help="目标 URL")
    parser.add_argument("-f", "--file", help="目标文件（每行一个URL）")
    parser.add_argument("--plugin", help="只运行指定插件")
    parser.add_argument("-o", "--output", choices=["terminal", "json"], default="terminal")
    parser.add_argument("--exploit", action="store_true", help="启用利用模式（默认只验证）")
    parser.add_argument("--cmd", default="id", help="利用模式下执行的命令")
    parser.add_argument("--timeout", type=int, default=10, help="请求超时（秒）")
    parser.add_argument("--list", action="store_true", help="列出所有可用插件")
    args = parser.parse_args()

    # 加载插件
    loader = PluginLoader(os.path.join(os.path.dirname(__file__), "plugins"))
    plugins = loader.load_all()

    if args.list:
        print(f"vuln-verify 插件列表 ({len(plugins)} 个):")
        print(f"{'插件名':20s} {'严重程度':12s} {'指纹条件':30s} {'描述'}")
        print("-" * 90)
        for p in sorted(plugins, key=lambda x: x.name):
            desc = p.description[:48]
            print(f"{p.name:20s} {p.severity:12s} {str(p.fingerprints[:2]):30s} {desc}")
        return

    # 收集目标
    targets = []
    if args.file:
        with open(args.file) as f:
            targets = [line.strip() for line in f if line.strip()]
    elif args.target:
        targets = [args.target]
    else:
        parser.print_help()
        sys.exit(1)

    # 过滤插件
    active_plugins = plugins
    if args.plugin:
        active_plugins = [p for p in plugins if args.plugin.lower() in p.name.lower()]
        if not active_plugins:
            print(f"[-] 没有找到匹配的插件: {args.plugin}")
            sys.exit(1)

    # 初始化引擎
    engine = Engine(
        plugins=active_plugins,
        timeout=args.timeout,
        exploit=args.exploit,
        cmd=args.cmd,
    )

    # 选择输出
    if args.output == "json":
        outputter = JSONOutput()
    else:
        outputter = TerminalOutput()

    # 执行
    for target in targets:
        engine.run(target)
        outputter.render(engine.results[-1] if engine.results else None, args)


if __name__ == "__main__":
    main()
