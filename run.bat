@echo off
setlocal
title SME Cybersecurity Risk Monitor v2.0

if "%JAVA_HOME%"=="" (
    set "JAVA_HOME=C:\Users\siirr\.p2\pool\plugins\org.eclipse.justj.openjdk.hotspot.jre.full.win32.x86_64_21.0.10.v20260205-0638\jre"
)
set "PATH=%JAVA_HOME%\bin;%PATH%"

cd /d "%~dp0"

echo ======================================================================
echo    SME Cybersecurity Risk Monitor v2.0 (Phase-1 + Phase-2 Complete)
echo ======================================================================
echo [1/2] Using Java runtime: %JAVA_HOME%\bin\java.exe
echo [2/2] Launching application on http://localhost:8085 ...
echo.
echo Open your web browser to:
echo   --^> Sign In Portal:   http://localhost:8085/login
echo   --^> Dashboard:        http://localhost:8085/dashboard
echo   --^> Asset Inventory:  http://localhost:8085/assets
echo   --^> NIST CSF Audit:   http://localhost:8085/compliance
echo   --^> Alerts ^& NVD:     http://localhost:8085/alerts
echo   --^> Risk Playbook:    http://localhost:8085/playbook
echo   --^> Executive Report: http://localhost:8085/report
echo   --^> H2 Database DB:   http://localhost:8085/h2-console (Admin only)
echo.
echo Demo Role Credentials:
echo   --^> IT Admin (Full):  admin / admin123
echo   --^> SME Owner (View): owner / owner123
echo.
echo (Press Ctrl+C to stop the server at any time)
echo ======================================================================
echo.

call "%~dp0mvnw.cmd" spring-boot:run
pause
