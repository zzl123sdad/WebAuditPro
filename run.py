"""
WebAuditPro 启动脚本
"""

from webaudit.app import app

if __name__ == '__main__':
    print("=" * 50)
    print("WebAuditPro - Web渗透测试与代码审计工具")
    print("=" * 50)
    print("访问: http://127.0.0.1:5000")
    print("=" * 50)
    app.run(host='0.0.0.0', port=5000, debug=True)
