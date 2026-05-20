"""
Web漏洞扫描模块
支持: SQL注入, XSS, 敏感信息泄露, 目录遍历, 命令注入等
"""

import re
import requests
import urllib.parse
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "严重"
    HIGH = "高危"
    MEDIUM = "中危"
    LOW = "低危"
    INFO = "信息"


@dataclass
class Vulnerability:
    name: str
    severity: Severity
    url: str
    description: str
    evidence: str
    parameter: Optional[str] = None
    payload: Optional[str] = None
    remediation: str = ""


@dataclass
class ScanResult:
    target_url: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    scan_time: float = 0.0
    pages_scanned: int = 0

    def to_dict(self):
        return {
            "target_url": self.target_url,
            "vulnerabilities": [
                {
                    "name": v.name,
                    "severity": v.severity.value,
                    "url": v.url,
                    "description": v.description,
                    "evidence": v.evidence,
                    "parameter": v.parameter,
                    "payload": v.payload,
                    "remediation": v.remediation,
                }
                for v in self.vulnerabilities
            ],
            "scan_time": self.scan_time,
            "pages_scanned": self.pages_scanned,
        }


class WebScanner:
    """Web漏洞扫描器"""

    def __init__(self, timeout: int = 10, delay: float = 0.5):
        self.timeout = timeout
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WebAuditPro/1.0"
        })

    def scan(self, target_url: str) -> ScanResult:
        """执行完整扫描"""
        import time
        start_time = time.time()
        result = ScanResult(target_url=target_url)

        # 1. 基础信息收集
        self._check_basic_info(target_url, result)

        # 2. SQL注入检测
        self._check_sqli(target_url, result)

        # 3. XSS检测
        self._check_xss(target_url, result)

        # 4. 敏感文件检测
        self._check_sensitive_files(target_url, result)

        # 5. 目录遍历检测
        self._check_directory_traversal(target_url, result)

        # 6. 命令注入检测
        self._check_command_injection(target_url, result)

        # 7. 安全头检测
        self._check_security_headers(target_url, result)

        # 8. SSL/TLS检测
        self._check_ssl(target_url, result)

        result.scan_time = time.time() - start_time
        return result

    def _check_basic_info(self, url: str, result: ScanResult):
        """基础信息收集"""
        try:
            resp = self.session.get(url, timeout=self.timeout, verify=False)
            result.pages_scanned += 1

            # 检查服务器信息泄露
            server = resp.headers.get("Server", "")
            if server:
                result.vulnerabilities.append(Vulnerability(
                    name="服务器信息泄露",
                    severity=Severity.INFO,
                    url=url,
                    description=f"HTTP响应头暴露了服务器信息: {server}",
                    evidence=f"Server: {server}",
                    remediation="配置Web服务器隐藏版本信息"
                ))

            # 检查技术栈信息
            for header in ["X-Powered-By", "X-AspNet-Version"]:
                if header in resp.headers:
                    result.vulnerabilities.append(Vulnerability(
                        name="技术栈信息泄露",
                        severity=Severity.INFO,
                        url=url,
                        description=f"HTTP响应头暴露了技术信息: {header}: {resp.headers[header]}",
                        evidence=f"{header}: {resp.headers[header]}",
                        remediation="移除或修改暴露技术信息的HTTP头"
                    ))

            # 提取表单
            forms = re.findall(r'<form[^>]+action=["\']([^"\']*)["\']', resp.text, re.IGNORECASE)
            for form_action in forms:
                result.vulnerabilities.append(Vulnerability(
                    name="发现表单",
                    severity=Severity.INFO,
                    url=urllib.parse.urljoin(url, form_action),
                    description="发现HTML表单，可能存在注入点",
                    evidence=f"Form action: {form_action}",
                ))

        except requests.RequestException as e:
            pass

    def _check_sqli(self, url: str, result: ScanResult):
        """SQL注入检测"""
        sqli_payloads = [
            ("'", "SQL syntax error"),
            ("\"", "SQL syntax error"),
            ("' OR '1'='1", "mysql_fetch"),
            ("' OR 1=1--", "ORA-"),
            ("1' AND '1'='1", "You have an error"),
            ("1' UNION SELECT NULL--", "union"),
        ]

        # 检测URL参数
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        for param_name in params:
            for payload, indicator in sqli_payloads:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    result.pages_scanned += 1

                    if indicator.lower() in resp.text.lower() or resp.status_code == 500:
                        result.vulnerabilities.append(Vulnerability(
                            name="SQL注入",
                            severity=Severity.CRITICAL,
                            url=test_url,
                            description=f"参数 '{param_name}' 可能存在SQL注入漏洞",
                            evidence=f"Payload: {payload}, Response contains SQL error indicator",
                            parameter=param_name,
                            payload=payload,
                            remediation="使用参数化查询/预编译语句，过滤用户输入"
                        ))
                        break
                except requests.RequestException:
                    pass

    def _check_xss(self, url: str, result: ScanResult):
        """XSS检测"""
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "\"><script>alert('XSS')</script>",
            "javascript:alert('XSS')",
        ]

        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        for param_name in params:
            for payload in xss_payloads:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    result.pages_scanned += 1

                    if payload.lower() in resp.text.lower():
                        result.vulnerabilities.append(Vulnerability(
                            name="跨站脚本攻击(XSS)",
                            severity=Severity.HIGH,
                            url=test_url,
                            description=f"参数 '{param_name}' 可能存在反射型XSS漏洞",
                            evidence=f"Payload reflected in response: {payload[:50]}...",
                            parameter=param_name,
                            payload=payload,
                            remediation="对用户输入进行HTML编码，设置Content-Security-Policy头"
                        ))
                        break
                except requests.RequestException:
                    pass

    def _check_sensitive_files(self, url: str, result: ScanResult):
        """敏感文件检测"""
        sensitive_paths = [
            "/robots.txt",
            "/sitemap.xml",
            "/.env",
            "/.git/config",
            "/.git/HEAD",
            "/wp-config.php.bak",
            "/config.php",
            "/database.yml",
            "/.htaccess",
            "/server-status",
            "/admin/",
            "/phpinfo.php",
            "/test.php",
            "/backup.sql",
            "/debug.log",
        ]

        base_url = f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"

        for path in sensitive_paths:
            test_url = base_url + path
            try:
                resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                result.pages_scanned += 1

                if resp.status_code == 200 and len(resp.text) > 10:
                    severity = Severity.HIGH if path in ["/.env", "/.git/config", "/.git/HEAD"] else Severity.MEDIUM
                    result.vulnerabilities.append(Vulnerability(
                        name="敏感文件可访问",
                        severity=severity,
                        url=test_url,
                        description=f"敏感文件/目录可公开访问: {path}",
                        evidence=f"HTTP {resp.status_code}, Content-Length: {len(resp.text)}",
                        remediation="限制敏感文件的访问权限，配置Web服务器禁止访问"
                    ))
            except requests.RequestException:
                pass

    def _check_directory_traversal(self, url: str, result: ScanResult):
        """目录遍历检测"""
        traversal_payloads = [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\win.ini",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        ]

        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        for param_name in params:
            for payload in traversal_payloads:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    result.pages_scanned += 1

                    if "root:" in resp.text or "MAPI" in resp.text:
                        result.vulnerabilities.append(Vulnerability(
                            name="目录遍历漏洞",
                            severity=Severity.CRITICAL,
                            url=test_url,
                            description=f"参数 '{param_name}' 可能存在目录遍历漏洞",
                            evidence=f"Payload: {payload}",
                            parameter=param_name,
                            payload=payload,
                            remediation="验证并规范化文件路径，使用白名单限制访问范围"
                        ))
                        break
                except requests.RequestException:
                    pass

    def _check_command_injection(self, url: str, result: ScanResult):
        """命令注入检测"""
        cmd_payloads = [
            (";id", "uid="),
            ("|whoami", "nt authority"),
            ("$(whoami)", "root"),
            ("`id`", "uid="),
        ]

        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        for param_name in params:
            for payload, indicator in cmd_payloads:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_query = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{test_query}"

                try:
                    resp = self.session.get(test_url, timeout=self.timeout, verify=False)
                    result.pages_scanned += 1

                    if indicator.lower() in resp.text.lower():
                        result.vulnerabilities.append(Vulnerability(
                            name="命令注入漏洞",
                            severity=Severity.CRITICAL,
                            url=test_url,
                            description=f"参数 '{param_name}' 可能存在命令注入漏洞",
                            evidence=f"Payload: {payload}",
                            parameter=param_name,
                            payload=payload,
                            remediation="避免直接执行用户输入的命令，使用安全的API替代系统调用"
                        ))
                        break
                except requests.RequestException:
                    pass

    def _check_security_headers(self, url: str, result: ScanResult):
        """安全头检测"""
        try:
            resp = self.session.get(url, timeout=self.timeout, verify=False)
            result.pages_scanned += 1

            security_headers = {
                "Content-Security-Policy": ("缺少CSP头，可能导致XSS攻击", Severity.HIGH, "设置Content-Security-Policy头限制资源加载来源"),
                "X-Content-Type-Options": ("缺少X-Content-Type-Options头，可能导致MIME类型混淆攻击", Severity.MEDIUM, "设置X-Content-Type-Options: nosniff"),
                "X-Frame-Options": ("缺少X-Frame-Options头，可能导致点击劫持攻击", Severity.MEDIUM, "设置X-Frame-Options: DENY或SAMEORIGIN"),
                "Strict-Transport-Security": ("缺少HSTS头，可能导致降级攻击", Severity.MEDIUM, "设置Strict-Transport-Security头强制HTTPS"),
                "X-XSS-Protection": ("缺少X-XSS-Protection头", Severity.LOW, "设置X-XSS-Protection: 1; mode=block"),
                "Referrer-Policy": ("缺少Referrer-Policy头，可能泄露敏感URL信息", Severity.LOW, "设置Referrer-Policy头控制referrer信息"),
                "Permissions-Policy": ("缺少Permissions-Policy头", Severity.INFO, "设置Permissions-Policy头限制浏览器功能"),
            }

            for header, (desc, severity, remediation) in security_headers.items():
                if header not in resp.headers:
                    result.vulnerabilities.append(Vulnerability(
                        name=f"缺失安全头: {header}",
                        severity=severity,
                        url=url,
                        description=desc,
                        evidence=f"Missing header: {header}",
                        remediation=remediation
                    ))
        except requests.RequestException:
            pass

    def _check_ssl(self, url: str, result: ScanResult):
        """SSL/TLS基础检测"""
        if not url.startswith("https://"):
            result.vulnerabilities.append(Vulnerability(
                name="未使用HTTPS",
                severity=Severity.HIGH,
                url=url,
                description="网站未启用HTTPS加密传输",
                evidence="URL scheme is http://",
                remediation="配置SSL证书，强制使用HTTPS传输"
            ))
