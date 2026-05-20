"""
代码审计模块
支持: Python, PHP, JavaScript, Java 等语言的常见漏洞检测
"""

import re
import os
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
class CodeIssue:
    rule_id: str
    name: str
    severity: Severity
    file_path: str
    line_number: int
    line_content: str
    description: str
    remediation: str
    cwe_id: Optional[str] = None

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content.strip(),
            "description": self.description,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
        }


@dataclass
class AuditResult:
    target_path: str
    issues: List[CodeIssue] = field(default_factory=list)
    files_scanned: int = 0
    total_lines: int = 0

    def to_dict(self):
        return {
            "target_path": self.target_path,
            "issues": [i.to_dict() for i in self.issues],
            "files_scanned": self.files_scanned,
            "total_lines": self.total_lines,
        }


class CodeAuditor:
    """代码审计器"""

    def __init__(self):
        self.python_rules = self._get_python_rules()
        self.php_rules = self._get_php_rules()
        self.js_rules = self._get_js_rules()
        self.java_rules = self._get_java_rules()

    def audit(self, target_path: str) -> AuditResult:
        """执行代码审计"""
        result = AuditResult(target_path=target_path)

        if os.path.isfile(target_path):
            self._audit_file(target_path, result)
        elif os.path.isdir(target_path):
            for root, dirs, files in os.walk(target_path):
                # 跳过隐藏目录和常见非源码目录
                dirs[:] = [d for d in dirs if not d.startswith('.') and d not in 
                          ('node_modules', 'vendor', '__pycache__', '.git', 'venv', 'env')]
                for file in files:
                    file_path = os.path.join(root, file)
                    self._audit_file(file_path, result)

        return result

    def _audit_file(self, file_path: str, result: AuditResult):
        """审计单个文件"""
        ext = os.path.splitext(file_path)[1].lower()

        rules = {
            '.py': self.python_rules,
            '.php': self.php_rules,
            '.js': self.js_rules,
            '.jsx': self.js_rules,
            '.ts': self.js_rules,
            '.tsx': self.js_rules,
            '.java': self.java_rules,
        }.get(ext)

        if not rules:
            return

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

            result.files_scanned += 1
            result.total_lines += len(lines)

            for line_num, line in enumerate(lines, 1):
                for rule in rules:
                    if rule['pattern'].search(line):
                        result.issues.append(CodeIssue(
                            rule_id=rule['id'],
                            name=rule['name'],
                            severity=rule['severity'],
                            file_path=file_path,
                            line_number=line_num,
                            line_content=line,
                            description=rule['description'],
                            remediation=rule['remediation'],
                            cwe_id=rule.get('cwe_id'),
                        ))
        except Exception:
            pass

    def _get_python_rules(self) -> List[Dict]:
        """Python漏洞规则"""
        return [
            {
                'id': 'PY001',
                'name': 'SQL注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(execute|cursor\.execute)\s*\(\s*["\'].*%s|["\'].*\.format\s*\(|f["\'].*SELECT|f["\'].*INSERT|f["\'].*UPDATE|f["\'].*DELETE', re.IGNORECASE),
                'description': '使用字符串格式化构造SQL查询，可能导致SQL注入',
                'remediation': '使用参数化查询: cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                'cwe_id': 'CWE-89',
            },
            {
                'id': 'PY002',
                'name': '命令注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(os\.system|subprocess\.(call|run|Popen)|commands\.getoutput)\s*\(.*(%|\.format|f["\']|\+)', re.IGNORECASE),
                'description': '使用用户输入构造系统命令，可能导致命令注入',
                'remediation': '使用subprocess.run()并传递参数列表，避免shell=True',
                'cwe_id': 'CWE-78',
            },
            {
                'id': 'PY003',
                'name': '不安全的反序列化',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(pickle|yaml|marshal|shelve)\.(loads?|load|Unpickler)', re.IGNORECASE),
                'description': '使用不安全的反序列化方法，可能导致远程代码执行',
                'remediation': '使用json模块替代pickle，或使用yaml.safe_load()替代yaml.load()',
                'cwe_id': 'CWE-502',
            },
            {
                'id': 'PY004',
                'name': '硬编码密码/密钥',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(password|passwd|secret|api_key|apikey|token|access_key)\s*=\s*["\'][^"\']{4,}["\']', re.IGNORECASE),
                'description': '代码中硬编码了敏感信息',
                'remediation': '使用环境变量或配置文件管理敏感信息',
                'cwe_id': 'CWE-798',
            },
            {
                'id': 'PY005',
                'name': '不安全的随机数',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'random\.(random|randint|choice|randrange|sample)', re.IGNORECASE),
                'description': '使用伪随机数生成器，不适合安全敏感场景',
                'remediation': '使用secrets模块生成安全随机数: secrets.token_urlsafe()',
                'cwe_id': 'CWE-330',
            },
            {
                'id': 'PY006',
                'name': '路径遍历',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'open\s*\(.*(\+|\.format|f["\']|%).*\)', re.IGNORECASE),
                'description': '使用用户输入构造文件路径，可能导致路径遍历',
                'remediation': '使用os.path.realpath()验证路径，限制在允许的目录内',
                'cwe_id': 'CWE-22',
            },
            {
                'id': 'PY007',
                'name': '不安全的eval/exec',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(eval|exec|compile)\s*\(', re.IGNORECASE),
                'description': '使用eval/exec执行动态代码，可能导致代码注入',
                'remediation': '避免使用eval/exec，使用ast.literal_eval()或安全的替代方案',
                'cwe_id': 'CWE-95',
            },
            {
                'id': 'PY008',
                'name': '不安全的哈希算法',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'(hashlib\.(md5|sha1)|\.md5\(|\.sha1\()', re.IGNORECASE),
                'description': '使用不安全的哈希算法(MD5/SHA1)',
                'remediation': '使用SHA-256或更强的哈希算法: hashlib.sha256()',
                'cwe_id': 'CWE-328',
            },
            {
                'id': 'PY009',
                'name': '调试模式开启',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(DEBUG\s*=\s*True|app\.run\s*\(.*debug\s*=\s*True)', re.IGNORECASE),
                'description': '生产环境不应开启调试模式',
                'remediation': '在生产环境中设置DEBUG=False',
                'cwe_id': 'CWE-489',
            },
            {
                'id': 'PY010',
                'name': '不安全的XML解析',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(xml\.etree\.ElementTree|xml\.dom|minidom|lxml\.etree)\.parse', re.IGNORECASE),
                'description': '可能受到XXE攻击',
                'remediation': '使用defusedxml库或禁用外部实体解析',
                'cwe_id': 'CWE-611',
            },
        ]

    def _get_php_rules(self) -> List[Dict]:
        """PHP漏洞规则"""
        return [
            {
                'id': 'PHP001',
                'name': 'SQL注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(mysql_query|mysqli_query|PDO.*query)\s*\(.*(\.|\\$)', re.IGNORECASE),
                'description': '直接使用变量构造SQL查询',
                'remediation': '使用预处理语句: $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");',
                'cwe_id': 'CWE-89',
            },
            {
                'id': 'PHP002',
                'name': '命令注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(system|exec|passthru|shell_exec|popen|proc_open)\s*\(.*\\$', re.IGNORECASE),
                'description': '使用用户输入执行系统命令',
                'remediation': '避免使用系统命令，或使用escapeshellarg()转义参数',
                'cwe_id': 'CWE-78',
            },
            {
                'id': 'PHP003',
                'name': '文件包含漏洞',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(include|require|include_once|require_once)\s*\(.*\\$', re.IGNORECASE),
                'description': '动态文件包含可能导致远程文件包含(RFI)',
                'remediation': '使用白名单验证文件名，避免动态包含',
                'cwe_id': 'CWE-98',
            },
            {
                'id': 'PHP004',
                'name': 'XSS漏洞',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'echo\s*.*(\$_GET|\$_POST|\$_REQUEST|\$_COOKIE)', re.IGNORECASE),
                'description': '直接输出用户输入，可能导致XSS',
                'remediation': '使用htmlspecialchars()转义输出: echo htmlspecialchars($input, ENT_QUOTES);',
                'cwe_id': 'CWE-79',
            },
            {
                'id': 'PHP005',
                'name': '不安全的反序列化',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'unserialize\s*\(', re.IGNORECASE),
                'description': '反序列化用户输入可能导致远程代码执行',
                'remediation': '避免反序列化用户输入，或使用json替代',
                'cwe_id': 'CWE-502',
            },
            {
                'id': 'PHP006',
                'name': '弱密码哈希',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'(md5|sha1)\s*\(', re.IGNORECASE),
                'description': '使用不安全的哈希算法存储密码',
                'remediation': '使用password_hash()和password_verify()',
                'cwe_id': 'CWE-328',
            },
            {
                'id': 'PHP007',
                'name': 'eval代码注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'eval\s*\(', re.IGNORECASE),
                'description': '使用eval执行动态代码',
                'remediation': '避免使用eval，使用安全的替代方案',
                'cwe_id': 'CWE-95',
            },
            {
                'id': 'PHP008',
                'name': '文件上传漏洞',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'move_uploaded_file\s*\(', re.IGNORECASE),
                'description': '文件上传未验证文件类型',
                'remediation': '验证文件MIME类型和扩展名，重命名上传文件',
                'cwe_id': 'CWE-434',
            },
        ]

    def _get_js_rules(self) -> List[Dict]:
        """JavaScript漏洞规则"""
        return [
            {
                'id': 'JS001',
                'name': 'eval代码注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'eval\s*\(', re.IGNORECASE),
                'description': '使用eval执行动态代码',
                'remediation': '避免使用eval，使用JSON.parse()或Function构造器',
                'cwe_id': 'CWE-95',
            },
            {
                'id': 'JS002',
                'name': 'innerHTML XSS',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'\.innerHTML\s*=', re.IGNORECASE),
                'description': '使用innerHTML可能导致XSS',
                'remediation': '使用textContent或createElement()替代innerHTML',
                'cwe_id': 'CWE-79',
            },
            {
                'id': 'JS003',
                'name': 'document.write XSS',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'document\.write\s*\(', re.IGNORECASE),
                'description': '使用document.write可能导致XSS',
                'remediation': '使用DOM API替代document.write',
                'cwe_id': 'CWE-79',
            },
            {
                'id': 'JS004',
                'name': '不安全的setTimeout/setInterval',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'(setTimeout|setInterval)\s*\(\s*["\']', re.IGNORECASE),
                'description': '使用字符串作为setTimeout/setInterval参数',
                'remediation': '传递函数引用而非字符串',
                'cwe_id': 'CWE-95',
            },
            {
                'id': 'JS005',
                'name': '硬编码密钥',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(api[_-]?key|secret|token|password)\s*[:=]\s*["\'][^"\']{4,}["\']', re.IGNORECASE),
                'description': '代码中硬编码了敏感信息',
                'remediation': '使用环境变量管理敏感信息',
                'cwe_id': 'CWE-798',
            },
            {
                'id': 'JS006',
                'name': '不安全的正则(ReDoS)',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'new RegExp\s*\(.*\+', re.IGNORECASE),
                'description': '动态构造正则表达式可能导致ReDoS攻击',
                'remediation': '避免使用用户输入构造正则表达式',
                'cwe_id': 'CWE-1333',
            },
        ]

    def _get_java_rules(self) -> List[Dict]:
        """Java漏洞规则"""
        return [
            {
                'id': 'JAVA001',
                'name': 'SQL注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'(createStatement|executeQuery|executeUpdate)\s*\(.*(\+|String\.format)', re.IGNORECASE),
                'description': '使用字符串拼接构造SQL查询',
                'remediation': '使用PreparedStatement: pstmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?");',
                'cwe_id': 'CWE-89',
            },
            {
                'id': 'JAVA002',
                'name': '命令注入',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'Runtime\.getRuntime\(\)\.exec\s*\(.*(\+|String\.format)', re.IGNORECASE),
                'description': '使用用户输入执行系统命令',
                'remediation': '使用ProcessBuilder并传递参数数组',
                'cwe_id': 'CWE-78',
            },
            {
                'id': 'JAVA003',
                'name': '不安全的反序列化',
                'severity': Severity.CRITICAL,
                'pattern': re.compile(r'ObjectInputStream|readObject\s*\(', re.IGNORECASE),
                'description': '反序列化不可信数据可能导致远程代码执行',
                'remediation': '避免反序列化不可信数据，或使用ObjectInputFilter',
                'cwe_id': 'CWE-502',
            },
            {
                'id': 'JAVA004',
                'name': 'XSS漏洞',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(getWriter\(\)\.print|response\.getWriter)\s*\(.*request\.', re.IGNORECASE),
                'description': '直接输出用户输入到响应',
                'remediation': '使用OWASP Java Encoder转义输出',
                'cwe_id': 'CWE-79',
            },
            {
                'id': 'JAVA005',
                'name': '弱加密算法',
                'severity': Severity.MEDIUM,
                'pattern': re.compile(r'(MessageDigest\.getInstance\s*\(\s*"(MD5|SHA1)"|Cipher\.getInstance\s*\(\s*"DES)', re.IGNORECASE),
                'description': '使用不安全的加密算法',
                'remediation': '使用SHA-256或AES-256',
                'cwe_id': 'CWE-328',
            },
            {
                'id': 'JAVA006',
                'name': '硬编码密码',
                'severity': Severity.HIGH,
                'pattern': re.compile(r'(password|passwd|secret)\s*=\s*"[^"]{4,}"', re.IGNORECASE),
                'description': '代码中硬编码了敏感信息',
                'remediation': '使用环境变量或配置文件管理敏感信息',
                'cwe_id': 'CWE-798',
            },
        ]
