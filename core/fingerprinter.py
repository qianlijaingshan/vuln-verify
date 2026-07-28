"""指纹识别器 - 确定目标技术栈"""
import urllib.request
import urllib.error
import socket
import hashlib
import re
from urllib.parse import urlparse

from .evidence import TargetProfile


class Fingerprinter:
    """确定目标技术栈，不做攻击"""

    def __init__(self, timeout=10):
        self.timeout = timeout

    def identify(self, url: str) -> TargetProfile:
        profile = TargetProfile(url=url)

        # 1. 基础 HTTP 探测
        self._http_probe(profile)

        # 2. 常见路径检测
        self._path_checks(profile)

        # 3. 端口探测
        self._port_scan(profile)

        return profile

    def _request(self, url, timeout=None):
        """发送 HTTP 请求，返回(status, headers, body)"""
        t = timeout or self.timeout
        try:
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            resp = urllib.request.urlopen(req, timeout=t)
            body = resp.read().decode("utf-8", errors="ignore")
            return resp.status, dict(resp.headers), body
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="ignore")
            return e.code, dict(e.headers), body
        except Exception:
            return 0, {}, ""

    def _http_probe(self, profile):
        """基础 HTTP 探测"""
        status, headers, body = self._request(profile.url)
        profile.status_code = status
        profile.headers = headers

        # Server 头
        profile.server = headers.get("Server", headers.get("server", ""))

        # Title
        m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE)
        if m:
            profile.title = m.group(1).strip()

        # 常见框架指纹（header + body）
        set_cookie = headers.get("Set-Cookie", headers.get("set-cookie", ""))
        if "rememberMe=deleteMe" in set_cookie:
            profile.framework.append("Shiro")

        framework_checks = {
            "ThinkPHP": ["ThinkPHP", "thinkphp"],
            "Shiro": ["rememberMe=deleteMe", "Apache Shiro"],
            "Spring": ["Whitelabel Error Page", "spring"],
            "Druid": ["Druid StatIndex", "DruidVersion"],
            "Swagger": ["Swagger UI", "swagger-ui"],
            "WordPress": ["wp-content", "wp-json"],
            "Drupal": ["Drupal.settings", "drupal"],
            "Joomla": ["joomla", "Joomla"],
        }
        for fw_name, keywords in framework_checks.items():
            if any(k.lower() in body.lower() for k in keywords):
                profile.framework.append(fw_name)

        # 通过 Server 头判断
        server_lower = profile.server.lower()
        if "apache" in server_lower:
            profile.language = ""  # 不猜测，Server头不足以确定语言
        elif "nginx" in server_lower:
            profile.language = ""
        elif "iis" in server_lower:
            profile.language = ""
        elif "gunicorn" in server_lower:
            profile.language = ""
        elif "jetty" in server_lower or "tomcat" in server_lower:
            profile.language = ""
        elif "caddy" in server_lower:
            profile.language = ""

    def _path_checks(self, profile):
        """常见路径检测"""
        checks = {
            "/console/": "JBoss",
            "/manager/html": "Tomcat Manager",
            "/actuator/health": "Spring Actuator",
            "/swagger-ui.html": "Swagger",
            "/druid/index.html": "Druid",
            "/.git/HEAD": "Git泄露",
            "/.env": "Env泄露",
            "/wp-admin/": "WordPress",
            "/thinkphp/logo.png": "ThinkPHP",
        }
        for path, name in checks.items():
            url = profile.url.rstrip("/") + path
            try:
                req = urllib.request.Request(url)
                req.add_header("User-Agent", "Mozilla/5.0")
                resp = urllib.request.urlopen(req, timeout=3)
                if resp.status == 200:
                    profile.framework.append(name)
            except Exception:
                pass

    def _port_scan(self, profile):
        """常见端口探测"""
        parsed = urlparse(profile.url)
        host = parsed.hostname or profile.url
        common_ports = {
            80: "HTTP", 443: "HTTPS", 8080: "HTTP-Proxy",
            3306: "MySQL", 6379: "Redis", 1433: "MSSQL",
            27017: "MongoDB", 22: "SSH", 21: "FTP",
            9200: "Elasticsearch", 5432: "PostgreSQL",
        }
        for port, name in common_ports.items():
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                result = s.connect_ex((host, port))
                s.close()
                if result == 0:
                    profile.open_ports.append(port)
            except Exception:
                pass