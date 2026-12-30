param(
    [Parameter(Mandatory=$true)][string]$ApiUrl,
    [Parameter(Mandatory=$true)][string]$BearerToken,
    [string]$ComputerName = $env:COMPUTERNAME,
    [int]$LookbackMinutes = 5,
    [int]$MaxEvents = 200,
    [switch]$IncludeSecurityLog
)

$ErrorActionPreference = "Stop"
if ($LookbackMinutes -lt 1 -or $LookbackMinutes -gt 1440) { throw "LookbackMinutes must be between 1 and 1440." }
if ($MaxEvents -lt 1 -or $MaxEvents -gt 500) { throw "MaxEvents must be between 1 and 500." }
if (-not $ApiUrl.StartsWith("https://")) { throw "Production collector requires HTTPS." }
if ([string]::IsNullOrWhiteSpace($BearerToken)) { throw "BearerToken is required." }

$since = (Get-Date).AddMinutes(-$LookbackMinutes)
$logs = @("System", "Application")
if ($IncludeSecurityLog) { $logs += "Security" }
$events = @()

foreach ($log in $logs) {
    try {
        $records = Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents $MaxEvents -ErrorAction Stop
    } catch [System.Exception] {
        if ($_.Exception.Message -match "No events were found") { continue }
        throw
    }
    foreach ($record in $records) {
        $kind = "network_connection"
        $message = [string]$record.Message
        if ($record.Id -in @(4625, 4771, 4776) -or $message -match "(?i)failed logon|authentication failure") {
            $kind = "authentication_failure"
        } elseif ($record.Id -in @(7045, 4697) -or $message -match "(?i)service installed") {
            $kind = "suspicious_process"
        } elseif ($record.Id -in @(4720, 4722) -or $message -match "(?i)user account was created") {
            $kind = "account_created"
        } elseif ($record.Id -in @(4672, 4732, 4756) -or $message -match "(?i)special privileges|member added to a security-enabled group") {
            $kind = "privilege_escalation"
        }
        $severity = switch ($record.Level) {
            1 { "critical" }
            2 { "high" }
            3 { "medium" }
            4 { "low" }
            default { "info" }
        }
        $stable = "$ComputerName|$log|$($record.RecordId)|$($record.ProviderName)"
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($stable)
            $eventId = "winevent-" + [Convert]::ToHexString($sha.ComputeHash($bytes)).ToLowerInvariant()
        } finally { $sha.Dispose() }
        $events += @{
            event_id = $eventId
            timestamp = $record.TimeCreated.ToUniversalTime().ToString("o")
            source = "windows-eventlog"
            event_type = $kind
            severity = $severity
            host = $ComputerName
            actor = $null
            message = ("$log/$($record.ProviderName) EventID=$($record.Id): " + $message).Substring(0, [Math]::Min(4000, ("$log/$($record.ProviderName) EventID=$($record.Id): " + $message).Length))
            attributes = @{
                channel = $log
                provider = [string]$record.ProviderName
                event_id = [string]$record.Id
                record_id = [string]$record.RecordId
            }
        }
    }
}
if ($events.Count -eq 0) { Write-Output "No matching Windows events in the selected interval."; exit 0 }

$headers = @{ Authorization = "Bearer $BearerToken" }
$body = @{ events = $events } | ConvertTo-Json -Depth 8
$uri = $ApiUrl.TrimEnd("/") + "/api/v1/telemetry/windows-events"
$result = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType "application/json" -Body $body -TimeoutSec 30
$result | ConvertTo-Json -Depth 8
