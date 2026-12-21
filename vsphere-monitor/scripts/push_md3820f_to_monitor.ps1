<#
.SYNOPSIS
    Dell PowerVault MD3820f 唯讀健康狀態採集與推送腳本（執行於 192.168.10.7 Windows 管理主機）。
.DESCRIPTION
    僅執行唯讀 SMcli 查詢指令（healthStatus / summary / physicalDisks），不修改任何儲存陣列設定，
    並將結果以 JSON POST 推送至 192.168.10.88:8083 戰情室（由戰情室統一解析、呈現與觸發 Telegram 告警）。
#>
param(
    [string]$ControllerIp = "192.168.100.10",
    [string]$ArrayName    = "Dell-MD3820f",
    [string]$MonitorUrl   = "http://192.168.10.88:8083/api/ingest/md3820f",
    [string]$IngestToken  = $env:MD3820F_INGEST_TOKEN,
    [string]$SmcliPath    = "C:\Program Files\Dell\MD Storage Software\MD Storage Manager\client\SMcli.exe"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Invoke-SmcliReadOnly {
    param([string]$CommandText)
    $out = & $SmcliPath $ControllerIp -c $CommandText 2>&1 | Out-String
    return $out
}

$errMsg = ""
$healthRaw = ""
$summaryRaw = ""
$disksRaw = ""

try {
    if (-not (Test-Path $SmcliPath)) {
        throw "找不到 SMcli.exe：$SmcliPath"
    }
    $healthRaw  = Invoke-SmcliReadOnly "show storageArray healthStatus;"
    $summaryRaw = Invoke-SmcliReadOnly "show storageArray summary;"
    try {
        $disksRaw = Invoke-SmcliReadOnly "show physicalDisks;"
    } catch {
        $disksRaw = ""
    }
} catch {
    $errMsg = $_.Exception.Message
}

$payload = [ordered]@{
    array_name    = $ArrayName
    controller_ip = $ControllerIp
    source_host   = $env:COMPUTERNAME
    collected_at  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss+00:00")
    health_raw    = $healthRaw
    summary_raw   = $summaryRaw
    disks_raw     = $disksRaw
    error         = $errMsg
}

$jsonBody = $payload | ConvertTo-Json -Depth 4 -Compress
$bytes = [System.Text.Encoding]::UTF8.GetBytes($jsonBody)

$headers = @{}
if ($IngestToken) {
    $headers["X-Ingest-Token"] = $IngestToken
}

$resp = Invoke-RestMethod -Uri $MonitorUrl -Method Post -Body $bytes -ContentType "application/json; charset=utf-8" -Headers $headers -TimeoutSec 20
Write-Output ("[{0}] MD3820f 推送成功 -> health={1}, disks={2}, failed={3}, drift={4}s" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $resp.health_status, $resp.disks_total, $resp.disks_failed, $resp.clock_drift_seconds)
