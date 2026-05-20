"""
WebAuditPro 测试模块
"""

import unittest
from webaudit.web_scanner import WebScanner, Severity, Vulnerability
from webaudit.code_auditor import CodeAuditor, Severity as CodeSeverity


class TestWebScanner(unittest.TestCase):
    def setUp(self):
        self.scanner = WebScanner(timeout=5)

    def test_scanner_init(self):
        """测试扫描器初始化"""
        self.assertEqual(self.scanner.timeout, 5)
        self.assertEqual(self.scanner.delay, 0.5)

    def test_vulnerability_dataclass(self):
        """测试漏洞数据类"""
        vuln = Vulnerability(
            name="SQL注入",
            severity=Severity.CRITICAL,
            url="http://test.com",
            description="测试描述",
            evidence="测试证据"
        )
        self.assertEqual(vuln.name, "SQL注入")
        self.assertEqual(vuln.severity, Severity.CRITICAL)

    def test_scan_result_to_dict(self):
        """测试结果序列化"""
        from webaudit.web_scanner import ScanResult
        result = ScanResult(target_url="http://test.com")
        d = result.to_dict()
        self.assertEqual(d["target_url"], "http://test.com")
        self.assertIsInstance(d["vulnerabilities"], list)


class TestCodeAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = CodeAuditor()

    def test_auditor_init(self):
        """测试审计器初始化"""
        self.assertIsNotNone(self.auditor.python_rules)
        self.assertIsNotNone(self.auditor.php_rules)
        self.assertIsNotNone(self.auditor.js_rules)
        self.assertIsNotNone(self.auditor.java_rules)

    def test_python_sqli_detection(self):
        """测试Python SQL注入检测"""
        import tempfile
        import os
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write('cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)\n')
            f.flush()
            
            from webaudit.code_auditor import AuditResult
            result = AuditResult(target_path=f.name)
            self.auditor._audit_file(f.name, result)
            
            sqli_issues = [i for i in result.issues if i.rule_id == 'PY001']
            self.assertGreater(len(sqli_issues), 0)
            
            os.unlink(f.name)

    def test_python_hardcoded_password(self):
        """测试硬编码密码检测"""
        import tempfile
        import os
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write('password = "SuperSecret123"\n')
            f.flush()
            
            from webaudit.code_auditor import AuditResult
            result = AuditResult(target_path=f.name)
            self.auditor._audit_file(f.name, result)
            
            pwd_issues = [i for i in result.issues if i.rule_id == 'PY004']
            self.assertGreater(len(pwd_issues), 0)
            
            os.unlink(f.name)


if __name__ == '__main__':
    unittest.main()
