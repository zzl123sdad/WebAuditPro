"""
WebAuditPro - Web应用主程序
"""

import os
import json
import datetime
from flask import Flask, render_template, request, jsonify, send_from_directory
from werkzeug.utils import secure_filename

from webaudit.web_scanner import WebScanner, ScanResult
from webaudit.code_auditor import CodeAuditor, AuditResult

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50MB
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), '..', 'uploads')

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

scanner = WebScanner()
auditor = CodeAuditor()

# 存储扫描结果
scan_results = {}
audit_results = {}


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/scan/web', methods=['POST'])
def web_scan():
    """Web漏洞扫描API"""
    data = request.get_json()
    target_url = data.get('url', '').strip()

    if not target_url:
        return jsonify({"error": "请提供目标URL"}), 400

    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url

    try:
        result = scanner.scan(target_url)
        scan_id = datetime.datetime.now().strftime('%Y%m%d%H%M%S')
        scan_results[scan_id] = result.to_dict()

        return jsonify({
            "scan_id": scan_id,
            "result": result.to_dict()
        })
    except Exception as e:
        return jsonify({"error": f"扫描失败: {str(e)}"}), 500


@app.route('/api/scan/code', methods=['POST'])
def code_scan():
    """代码审计API"""
    if 'file' not in request.files and 'files' not in request.files:
        return jsonify({"error": "请上传代码文件"}), 400

    files = request.files.getlist('files')
    if not files or files[0].filename == '':
        return jsonify({"error": "请上传代码文件"}), 400

    upload_dir = os.path.join(app.config['UPLOAD_FOLDER'], datetime.datetime.now().strftime('%Y%m%d%H%M%S'))
    os.makedirs(upload_dir, exist_ok=True)

    for file in files:
        if file and file.filename:
            filename = secure_filename(file.filename)
            file.save(os.path.join(upload_dir, filename))

    try:
        result = auditor.audit(upload_dir)
        audit_id = datetime.datetime.now().strftime('%Y%m%d%H%M%S')
        audit_results[audit_id] = result.to_dict()

        return jsonify({
            "audit_id": audit_id,
            "result": result.to_dict()
        })
    except Exception as e:
        return jsonify({"error": f"审计失败: {str(e)}"}), 500


@app.route('/api/results/scan/<scan_id>')
def get_scan_result(scan_id):
    """获取扫描结果"""
    if scan_id in scan_results:
        return jsonify(scan_results[scan_id])
    return jsonify({"error": "未找到扫描结果"}), 404


@app.route('/api/results/audit/<audit_id>')
def get_audit_result(audit_id):
    """获取审计结果"""
    if audit_id in audit_results:
        return jsonify(audit_results[audit_id])
    return jsonify({"error": "未找到审计结果"}), 404


@app.route('/api/results/scan')
def list_scan_results():
    """列出所有扫描结果"""
    return jsonify({
        "results": [
            {"id": k, "target": v.get("target_url"), "vulnerabilities": len(v.get("vulnerabilities", []))}
            for k, v in scan_results.items()
        ]
    })


@app.route('/api/results/audit')
def list_audit_results():
    """列出所有审计结果"""
    return jsonify({
        "results": [
            {"id": k, "target": v.get("target_path"), "issues": len(v.get("issues", []))}
            for k, v in audit_results.items()
        ]
    })


@app.route('/api/export/scan/<scan_id>')
def export_scan_result(scan_id):
    """导出扫描结果为JSON"""
    if scan_id in scan_results:
        return jsonify(scan_results[scan_id])
    return jsonify({"error": "未找到扫描结果"}), 404


@app.route('/api/export/audit/<audit_id>')
def export_audit_result(audit_id):
    """导出审计结果为JSON"""
    if audit_id in audit_results:
        return jsonify(audit_results[audit_id])
    return jsonify({"error": "未找到审计结果"}), 404


if __name__ == '__main__':
    print("=" * 50)
    print("WebAuditPro - Web渗透测试与代码审计工具")
    print("=" * 50)
    print("访问: http://127.0.0.1:5000")
    print("=" * 50)
    app.run(host='0.0.0.0', port=5000, debug=True)
