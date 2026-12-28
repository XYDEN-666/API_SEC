@echo off
setlocal
cd /d "%~dp0..\frontend" || exit /b 1
if not exist node_modules\vite\bin\vite.js (
  call npm ci || exit /b 1
)
set "MOCK_API_PORT=18001"
set "VITE_PORT=15173"
set "VITE_API_BASE_URL=http://localhost:18001"
echo Open the Local address printed by Vite and keep this window open.
call npm run preview:mock
pause
