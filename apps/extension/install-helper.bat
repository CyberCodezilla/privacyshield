@echo off
chcp 65001 >nul
title Privacy Shield Extension Activator
cls
echo ==============================================================================
echo   🛡️  PRIVACY SHIELD — CHROME EXTENSION 1-CLICK ACTIVATOR
echo ==============================================================================
echo.
echo   [1/2] Opening Chrome Extensions page (chrome://extensions)...
start "" chrome "chrome://extensions" 2>nul
if %errorlevel% neq 0 (
    start "" "chrome://extensions" 2>nul
)

echo   [2/2] Opening this extension directory in File Explorer...
explorer .

echo.
echo ==============================================================================
echo   📋 QUICK 2-STEP FINISH:
echo ==============================================================================
echo   1. In Chrome, switch the "Developer mode" toggle ON (top-right corner).
echo   2. Click "Load unpacked" (top-left button) and select THIS folder!
echo ==============================================================================
echo.
echo   Once loaded, return to your Privacy Shield tab — it will auto-detect!
echo.
pause
