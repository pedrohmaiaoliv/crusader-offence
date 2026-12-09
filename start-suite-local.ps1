# Inicia a Suíte Operacional Crusader 100% LOCAL (Blue Team + Red Team)
# Crusader SOC (Blue Team):    http://127.0.0.1:8788
# Crusader Offence (Red Team): http://127.0.0.1:8789 (com Scan TCP Real de Rede Interna!)

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\Users\PedroMaia\crusader-soc; node scripts/preview.mjs"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\Users\PedroMaia\crusader-offence; `$env:LOCAL_SOC_URL='http://127.0.0.1:8788'; node scripts/local-server.mjs"

Write-Host "Crusader SOC Local:     http://127.0.0.1:8788" -ForegroundColor Cyan
Write-Host "Crusader Offence Local: http://127.0.0.1:8789" -ForegroundColor Red
