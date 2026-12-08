param(
    [int]$Port = 8090,
    [string]$HostAddress = "127.0.0.1"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Py = "$Root\.venv\Scripts\python.exe"

$selectedPort = & $Py -c @"
import socket, sys
preferred = int(sys.argv[1])
host = sys.argv[2]
candidates = [preferred, 8090, 8095, 8888, 9000] + list(range(8091, 8110))
seen = set()
for p in candidates:
    if p in seen:
        continue
    seen.add(p)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, p))
        print(p)
        sys.exit(0)
    except OSError:
        pass
    finally:
        s.close()
sys.exit(1)
"@ $Port $HostAddress

if ($LASTEXITCODE -ne 0 -or -not $selectedPort) {
    Write-Error "No free TCP port found on $HostAddress."
    exit 1
}

Write-Host "Starting AegisFlow v1.0.0 on http://${HostAddress}:${selectedPort}" -ForegroundColor Cyan
& $Py -m uvicorn aegisflow.api.main:app --host $HostAddress --port $selectedPort --reload
