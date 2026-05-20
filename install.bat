@echo off
echo ========================================
echo WebAuditPro 安装脚本
echo ========================================
echo.

echo [1/3] 检查Python环境...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未检测到Python，请先安装Python 3.8+
    pause
    exit /b 1
)
echo [成功] Python环境检测通过
echo.

echo [2/3] 安装依赖...
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo [错误] 依赖安装失败
    pause
    exit /b 1
)
echo [成功] 依赖安装完成
echo.

echo [3/3] 创建必要目录...
if not exist uploads mkdir uploads
if not exist results mkdir results
echo [成功] 目录创建完成
echo.

echo ========================================
echo 安装完成！
echo ========================================
echo.
echo 启动命令: python -m webaudit.app
echo 或: python run.py
echo.
echo 访问地址: http://127.0.0.1:5000
echo.
pause
