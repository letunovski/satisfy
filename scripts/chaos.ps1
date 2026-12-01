# chaos.ps1 - kill -9 loop: prove satisfy survives repeated murder.
# usage: powershell -File scripts/chaos.ps1 [-Rounds 10]
param([int]$Rounds = 10, [int]$Port = 7800)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$server = Join-Path $root "target\release\satisfy-server.exe"
$bench  = Join-Path $root "target\release\satisfy-bench.exe"
$dir    = Join-Path $root "chaos-data"
$fail   = 0

function Send-Cmd($parts) {
    $s = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port)
    $st = $s.GetStream()
    $msg = "*" + $parts.Count + "`r`n"
    foreach ($p in $parts) { $msg += "`$" + $p.Length + "`r`n$p`r`n" }
    $b = [Text.Encoding]::ASCII.GetBytes($msg)
    $st.Write($b, 0, $b.Length); $st.Flush()
    Start-Sleep -Milliseconds 100
    $rb = New-Object byte[] 4096
    $n = $st.Read($rb, 0, 4096)
    $s.Close()
    [Text.Encoding]::ASCII.GetString($rb, 0, $n)
}

function Dbsize {
    $r = Send-Cmd @("DBSIZE")
    if ($r -match ":(\d+)") { return [int]$Matches[1] }
    return -1
}

for ($i = 1; $i -le $Rounds; $i++) {
    Write-Host "=== round $i/$Rounds ==="
    $proc = Start-Process -FilePath $server `
        -ArgumentList "--port $Port --workers 4 --dir `"$dir`" --sync group" `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2

    # load for ~3s in background while server runs
    $b = Start-Process -FilePath $bench `
        -ArgumentList "--port $Port --clients 32 --requests 200000 --pipeline 16" `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2

    # murder it mid-write
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    if (-not $b.HasExited) { Stop-Process -Id $b.Id -Force -ErrorAction SilentlyContinue }
    Write-Host "killed pid $($proc.Id)"

    # restart and verify
    $proc = Start-Process -FilePath $server `
        -ArgumentList "--port $Port --workers 4 --dir `"$dir`" --sync group" `
        -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    $n = Dbsize
    $info = Send-Cmd @("INFO")
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue

    if ($n -lt 0) {
        Write-Host "FAIL: no response after restart"
        $fail++
    } else {
        $crashed = ($info -match "crashed_last_boot:1")
        Write-Host "recovered dbsize=$n crash_detected=$crashed"
        if (-not $crashed) { Write-Host "WARN: crash marker not set"; }
    }
}
Write-Host "=== done: $($Rounds - $fail)/$Rounds rounds survived ==="
if ($fail -gt 0) { exit 1 }
