#Requires -RunAsAdministrator
[CmdletBinding()]
param([string]$Root = "$HOME\mncs-fabric-worker\native")
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$exe = Join-Path $Root 'agent.exe'
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing $exe" }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -MultipleInstances IgnoreNew -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$triggers = @(
    New-ScheduledTaskTrigger -AtStartup
    New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
)
$jobs = [ordered]@{'MNCS-Fabric-Rendezvous'='win.json'; 'MNCS-Fabric-Worker'='direct.json'}
foreach ($name in $jobs.Keys) {
    $file = Join-Path $Root $jobs[$name]
    $config = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json
    if ($config.Direct -ne ($jobs[$name] -eq 'direct.json')) { throw "Wrong transport in $file" }
}
foreach ($name in $jobs.Keys) {
    $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory $Root -Argument $jobs[$name]
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Trigger $triggers -Force | Out-Null
    Start-ScheduledTask -TaskName $name
}
Start-Sleep 5
foreach ($name in $jobs.Keys) {
    $task = Get-ScheduledTask -TaskName $name
    if ($task.State -ne 'Running' -or $task.Principal.LogonType -ne 'S4U') {
        throw "$name failed to start: $((Get-ScheduledTaskInfo -TaskName $name).LastTaskResult)"
    }
    $task | Select-Object TaskName,State
}
$legacy = Get-ScheduledTask -TaskName 'MNCS-Fabric-Worker-Health' -ErrorAction SilentlyContinue
if ($legacy -and $legacy.Actions.Arguments -eq '/Run /TN MNCS-Fabric-Worker') {
    $legacy | Disable-ScheduledTask | Out-Null
}
