# WebAuditPro - Web渗透测试与代码审计工具

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/Version-1.0.0-orange.svg)]()

一款专业的Web应用渗透测试与代码安全审计工具，提供图形化Web界面，支持自动化漏洞扫描和源代码安全审查。

## 功能特性

### Web漏洞扫描
- SQL注入检测
- 跨站脚本攻击(XSS)检测
- 敏感文件/目录泄露检测
- 目录遍历漏洞检测
- 命令注入漏洞检测
- 安全HTTP头检测
- SSL/TLS配置检测
- 服务器信息泄露检测

### 代码审计
- **Python**: SQL注入、命令注入、不安全反序列化、硬编码密钥、不安全随机数、路径遍历、eval/exec滥用、弱哈希算法、调试模式、XXE等
- **PHP**: SQL注入、命令注入、文件包含、XSS、不安全反序列化、弱密码哈希、eval注入、文件上传等
- **JavaScript/TypeScript**: eval注入、innerHTML XSS、document.write、不安全定时器、硬编码密钥、ReDoS等
- **Java**: SQL注入、命令注入、不安全反序列化、XSS、弱加密算法、硬编码密码等

## 快速开始

### 环境要求
- Python 3.8+
- Windows/Linux/macOS

### 安装

#### 方法一: 使用安装脚本 (Windows)
```bash
install.bat
```

#### 方法二: 手动安装
```bash
# 克隆仓库
git clone https://github.com/yourusername/WebAuditPro.git
cd WebAuditPro

# 安装依赖
pip install -r requirements.txt

# 创建必要目录
mkdir uploads results
```

### 运行

```bash
python run.py
```

访问 http://127.0.0.1:5000 打开Web界面

## 使用说明

### Web漏洞扫描
1. 点击"Web漏洞扫描"标签
2. 输入目标URL (例如: https://example.com)
3. 点击"开始扫描"
4. 查看扫描结果，包括漏洞详情、严重程度、修复建议

### 代码审计
1. 点击"代码审计"标签
2. 上传源代码文件 (支持多文件上传)
3. 支持格式: .py, .php, .js, .jsx, .ts, .tsx, .java
4. 点击"开始审计"
5. 查看审计结果，包括问题代码行、CWE编号、修复建议

### 历史结果
- 点击"历史结果"标签查看所有扫描/审计记录
- 点击"查看"可查看详细结果

## API接口

### Web扫描
```bash
curl -X POST http://127.0.0.1:5000/api/scan/web \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

### 代码审计
```bash
curl -X POST http://127.0.0.1:5000/api/scan/code \
  -F "files=@app.py" \
  -F "files=config.py"
```

### 获取结果
```bash
# 获取扫描结果
curl http://127.0.0.1:5000/api/results/scan/<scan_id>

# 获取审计结果
curl http://127.0.0.1:5000/api/results/audit/<audit_id>

# 列出所有结果
curl http://127.0.0.1:5000/api/results/scan
curl http://127.0.0.1:5000/api/results/audit
```

## 项目结构

```
WebAuditPro/
├── webaudit/           # 核心模块
│   ├── __init__.py
│   ├── app.py          # Flask Web应用
│   ├── web_scanner.py  # Web漏洞扫描器
│   └── code_auditor.py # 代码审计器
├── templates/          # HTML模板
│   └── index.html
├── static/             # 静态资源
│   ├── css/style.css
│   └── js/main.js
├── uploads/            # 上传文件目录
├── results/            # 结果存储目录
├── tests/              # 测试目录
├── requirements.txt    # Python依赖
├── run.py              # 启动脚本
├── install.bat         # Windows安装脚本
└── README.md           # 说明文档
```

## 漏洞等级说明

| 等级 | 颜色 | 说明 |
|------|------|------|
| 严重 | 红色 | 可直接利用导致系统被控、数据泄露 |
| 高危 | 橙色 | 高风险漏洞，需要较少条件即可利用 |
| 中危 | 黄色 | 中等风险，需要特定条件利用 |
| 低危 | 绿色 | 低风险，信息泄露或配置问题 |
| 信息 | 蓝色 | 仅提供信息，不构成直接威胁 |

## 注意事项

1. **合法使用**: 本工具仅用于合法的渗透测试和安全审计，未经授权扫描他人网站可能违法
2. **扫描范围**: 建议仅在授权范围内使用，避免对生产环境造成影响
3. **结果验证**: 自动扫描结果需要人工验证，可能存在误报/漏报
4. **性能**: 大规模扫描可能耗时较长，请耐心等待

## 开发计划

- [ ] 支持更多漏洞类型 (SSRF, XXE, 反序列化等)
- [ ] 支持爬虫自动发现页面
- [ ] 支持认证扫描
- [ ] 导出PDF/HTML报告
- [ ] 支持自定义规则
- [ ] API密钥管理
- [ ] 多用户支持

## 免责声明

本工具仅供学习和合法的渗透测试使用。使用者应遵守当地法律法规，未经授权对他人系统进行扫描可能构成违法行为。开发者不对使用本工具造成的任何直接或间接损害负责。

## License

MIT License
