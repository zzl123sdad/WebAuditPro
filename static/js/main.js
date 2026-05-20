// Tab切换
document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
        
        tab.classList.add('active');
        document.getElementById(tab.dataset.tab).classList.add('active');
        
        if (tab.dataset.tab === 'results') {
            loadResults();
        }
    });
});

// Web漏洞扫描
document.getElementById('web-scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    
    const url = document.getElementById('target-url').value;
    const progress = document.getElementById('web-scan-progress');
    const result = document.getElementById('web-scan-result');
    
    progress.classList.remove('hidden');
    result.classList.add('hidden');
    
    try {
        const response = await fetch('/api/scan/web', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        
        const data = await response.json();
        
        if (data.error) {
            alert(data.error);
            return;
        }
        
        displayWebScanResult(data.result);
    } catch (error) {
        alert('扫描失败: ' + error.message);
    } finally {
        progress.classList.add('hidden');
    }
});

// 代码审计
document.getElementById('code-audit-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    
    const files = document.getElementById('code-files').files;
    const progress = document.getElementById('code-audit-progress');
    const result = document.getElementById('code-audit-result');
    
    if (files.length === 0) {
        alert('请选择文件');
        return;
    }
    
    progress.classList.remove('hidden');
    result.classList.add('hidden');
    
    const formData = new FormData();
    for (let file of files) {
        formData.append('files', file);
    }
    
    try {
        const response = await fetch('/api/scan/code', {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (data.error) {
            alert(data.error);
            return;
        }
        
        displayCodeAuditResult(data.result);
    } catch (error) {
        alert('审计失败: ' + error.message);
    } finally {
        progress.classList.add('hidden');
    }
});

// 显示Web扫描结果
function displayWebScanResult(result) {
    const resultDiv = document.getElementById('web-scan-result');
    const summaryDiv = document.getElementById('web-scan-summary');
    const vulnDiv = document.getElementById('web-scan-vulnerabilities');
    
    // 统计
    const severityCount = { '严重': 0, '高危': 0, '中危': 0, '低危': 0, '信息': 0 };
    result.vulnerabilities.forEach(v => {
        severityCount[v.severity] = (severityCount[v.severity] || 0) + 1;
    });
    
    summaryDiv.innerHTML = `
        <div class="summary">
            <div class="summary-item">
                <div class="count">${result.vulnerabilities.length}</div>
                <div class="label">总漏洞数</div>
            </div>
            <div class="summary-item">
                <div class="count severity-critical">${severityCount['严重']}</div>
                <div class="label">严重</div>
            </div>
            <div class="summary-item">
                <div class="count severity-high">${severityCount['高危']}</div>
                <div class="label">高危</div>
            </div>
            <div class="summary-item">
                <div class="count severity-medium">${severityCount['中危']}</div>
                <div class="label">中危</div>
            </div>
            <div class="summary-item">
                <div class="count severity-low">${severityCount['低危']}</div>
                <div class="label">低危</div>
            </div>
            <div class="summary-item">
                <div class="count">${result.pages_scanned}</div>
                <div class="label">扫描页面</div>
            </div>
            <div class="summary-item">
                <div class="count">${result.scan_time.toFixed(2)}s</div>
                <div class="label">扫描时间</div>
            </div>
        </div>
    `;
    
    // 漏洞列表
    if (result.vulnerabilities.length === 0) {
        vulnDiv.innerHTML = '<p class="no-results">未发现漏洞</p>';
    } else {
        vulnDiv.innerHTML = `
            <ul class="vulnerability-list">
                ${result.vulnerabilities.map(v => `
                    <li class="vulnerability-item ${getSeverityClass(v.severity)}">
                        <div class="vuln-header">
                            <span class="vuln-name">${v.name}</span>
                            <span class="severity-badge ${getSeverityClass(v.severity)}">${v.severity}</span>
                        </div>
                        <p class="vuln-detail">${v.description}</p>
                        <p class="vuln-detail"><strong>URL:</strong> ${v.url}</p>
                        ${v.parameter ? `<p class="vuln-detail"><strong>参数:</strong> ${v.parameter}</p>` : ''}
                        ${v.payload ? `<div class="vuln-evidence">Payload: ${escapeHtml(v.payload)}</div>` : ''}
                        <div class="remediation">${v.remediation}</div>
                    </li>
                `).join('')}
            </ul>
        `;
    }
    
    resultDiv.classList.remove('hidden');
}

// 显示代码审计结果
function displayCodeAuditResult(result) {
    const resultDiv = document.getElementById('code-audit-result');
    const summaryDiv = document.getElementById('code-audit-summary');
    const issueDiv = document.getElementById('code-audit-issues');
    
    // 统计
    const severityCount = { '严重': 0, '高危': 0, '中危': 0, '低危': 0, '信息': 0 };
    result.issues.forEach(i => {
        severityCount[i.severity] = (severityCount[i.severity] || 0) + 1;
    });
    
    summaryDiv.innerHTML = `
        <div class="summary">
            <div class="summary-item">
                <div class="count">${result.issues.length}</div>
                <div class="label">总问题数</div>
            </div>
            <div class="summary-item">
                <div class="count severity-critical">${severityCount['严重']}</div>
                <div class="label">严重</div>
            </div>
            <div class="summary-item">
                <div class="count severity-high">${severityCount['高危']}</div>
                <div class="label">高危</div>
            </div>
            <div class="summary-item">
                <div class="count severity-medium">${severityCount['中危']}</div>
                <div class="label">中危</div>
            </div>
            <div class="summary-item">
                <div class="count">${result.files_scanned}</div>
                <div class="label">扫描文件</div>
            </div>
            <div class="summary-item">
                <div class="count">${result.total_lines}</div>
                <div class="label">代码行数</div>
            </div>
        </div>
    `;
    
    // 问题列表
    if (result.issues.length === 0) {
        issueDiv.innerHTML = '<p class="no-results">未发现问题</p>';
    } else {
        issueDiv.innerHTML = `
            <ul class="issue-list">
                ${result.issues.map(i => `
                    <li class="issue-item ${getSeverityClass(i.severity)}">
                        <div class="issue-header">
                            <span class="issue-name">${i.name} [${i.rule_id}]</span>
                            <span class="severity-badge ${getSeverityClass(i.severity)}">${i.severity}</span>
                        </div>
                        <p class="issue-detail"><strong>文件:</strong> ${i.file_path}</p>
                        <p class="issue-detail"><strong>行号:</strong> ${i.line_number}</p>
                        <p class="issue-detail">${i.description}</p>
                        ${i.cwe_id ? `<p class="issue-detail"><strong>CWE:</strong> ${i.cwe_id}</p>` : ''}
                        <div class="issue-line">${escapeHtml(i.line_content)}</div>
                        <div class="remediation">${i.remediation}</div>
                    </li>
                `).join('')}
            </ul>
        `;
    }
    
    resultDiv.classList.remove('hidden');
}

// 加载历史结果
async function loadResults() {
    try {
        const [scanRes, auditRes] = await Promise.all([
            fetch('/api/results/scan'),
            fetch('/api/results/audit')
        ]);
        
        const scanData = await scanRes.json();
        const auditData = await auditRes.json();
        
        const scanList = document.getElementById('scan-list');
        const auditList = document.getElementById('audit-list');
        
        scanList.innerHTML = scanData.results.length ? scanData.results.map(r => `
            <li>
                <span>${r.target} (${r.vulnerabilities} 漏洞)</span>
                <a href="/api/results/scan/${r.id}" target="_blank">查看</a>
            </li>
        `).join('') : '<li>暂无记录</li>';
        
        auditList.innerHTML = auditData.results.length ? auditData.results.map(r => `
            <li>
                <span>${r.target} (${r.issues} 问题)</span>
                <a href="/api/results/audit/${r.id}" target="_blank">查看</a>
            </li>
        `).join('') : '<li>暂无记录</li>';
    } catch (error) {
        console.error('加载结果失败:', error);
    }
}

// 工具函数
function getSeverityClass(severity) {
    const map = {
        '严重': 'critical',
        '高危': 'high',
        '中危': 'medium',
        '低危': 'low',
        '信息': 'info'
    };
    return map[severity] || 'info';
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
