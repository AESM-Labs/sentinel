<#
SentinelAI on Windows: the same commands as the Makefile, for PowerShell.

    .\scripts\sentinel.ps1 demo
    .\scripts\sentinel.ps1 help

Needs Docker Desktop. Live capture also needs Python 3.12 or newer and Npcap
(https://npcap.com). If Windows refuses to run the script, allow local scripts
for this terminal first:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#>
param(
    [Parameter(Position = 0)] [string] $Command = "help",
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)] [string[]] $Rest
)

$ErrorActionPreference = "Stop"
# Show what went wrong in one line, not a PowerShell stack trace.
trap {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Py = Join-Path $Root ".venv\Scripts\python.exe"
$TaskName = "SentinelAI capture"
$AllProfiles = @("--profile", "demo", "--profile", "ntfy", "--profile", "capture")

# -- Settings from .env ------------------------------------------------------

function Read-DotEnv {
    $values = @{}
    if (Test-Path .env) {
        foreach ($line in Get-Content .env) {
            if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
                $value = $Matches[2].Trim()
                # A comment after the value, as in KEY=value  # note
                $value = ($value -replace '\s+#.*$', '').Trim()
                $values[$Matches[1]] = $value.Trim('"').Trim("'")
            }
        }
    }
    return $values
}

function Get-Setting([string] $Name, [string] $Default = "") {
    $envValue = [Environment]::GetEnvironmentVariable($Name)
    if ($envValue) { return $envValue }
    $fromFile = (Read-DotEnv)[$Name]
    if ($fromFile) { return $fromFile }
    return $Default
}

function Ensure-DotEnv {
    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
        Write-Host "Created .env from .env.example"
    }
}

# -- Docker ------------------------------------------------------------------

function Invoke-Compose {
    param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $Arguments)
    $base = @("compose", "-f", "docker/docker-compose.yml")
    if (Test-Path .env) { $base += @("--env-file", ".env") }
    & docker @base @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($Arguments -join ' ') failed" }
}

function Get-DashboardUrl { "http://localhost:$(Get-Setting 'DASHBOARD_UI_PORT' '3001')" }

# -- Capture -----------------------------------------------------------------

function Require-Venv {
    if (-not (Test-Path $Py)) { throw "Run '.\scripts\sentinel.ps1 setup' first." }
}

# Npcap names interfaces \Device\NPF_{GUID}. Accept Windows' own name for the
# adapter ("Wi-Fi", "Ethernet") and look the GUID up; with nothing set, use
# the adapter that carries the default route.
function Resolve-CaptureInterface {
    $wanted = Get-Setting "CAPTURE_INTERFACE"
    if ($wanted -like '\Device\*') { return $wanted }
    if ($wanted) {
        $adapter = Get-NetAdapter -Name $wanted -ErrorAction SilentlyContinue
        if (-not $adapter) {
            throw "No network adapter called '$wanted'. Run '.\scripts\sentinel.ps1 interfaces' to see the names."
        }
    } else {
        $route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric | Select-Object -First 1
        if (-not $route) { throw "No default route found. Set CAPTURE_INTERFACE in .env (see 'interfaces')." }
        $adapter = Get-NetAdapter -InterfaceIndex $route.ifIndex
        Write-Host "CAPTURE_INTERFACE isn't set: using '$($adapter.Name)', which carries your internet traffic."
    }
    return "\Device\NPF_$($adapter.InterfaceGuid)"
}

function Test-Npcap {
    $dll = Join-Path $env:SystemRoot "System32\Npcap\wpcap.dll"
    if (-not (Test-Path $dll)) { throw "Npcap isn't installed. Install it from https://npcap.com, then try again." }
}

function Start-Capture {
    $profiles = Get-Setting "COMPOSE_PROFILES"
    if ($profiles -split ',' -contains 'capture') {
        throw "COMPOSE_PROFILES includes capture, which only works on Linux. Remove it from .env."
    }
    Require-Venv
    Test-Npcap
    $env:CAPTURE_INTERFACE = Resolve-CaptureInterface
    if (-not $env:REDIS_HOST) { $env:REDIS_HOST = "localhost" }
    Write-Host "Capturing on $env:CAPTURE_INTERFACE. Stop with Ctrl+C."
    & $Py capture_service\capture.py
    if ($LASTEXITCODE -ne 0) {
        Write-Host "If it says access is denied, run this terminal as Administrator, or reinstall Npcap without 'Restrict Npcap driver's access to Administrators only'."
        exit $LASTEXITCODE
    }
}

function Show-Interfaces {
    Get-NetAdapter | Where-Object Status -eq "Up" | Sort-Object Name |
        Select-Object Name, InterfaceDescription, @{ n = "Npcap name"; e = { "\Device\NPF_$($_.InterfaceGuid)" } } |
        Format-Table -AutoSize
    Write-Host "Set CAPTURE_INTERFACE in .env to a Name from this list, such as Wi-Fi or Ethernet."
}

# Runs capture at startup as SYSTEM, restarting it if it stops, like the macOS
# LaunchDaemon. Capture writes and rotates logs\capture.log itself (10 MB, 3
# old files kept); logs\capture.task.log only gets what Python prints before that.
function Install-CaptureTask {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw "Run this from a terminal opened as Administrator." }
    Require-Venv
    Test-Npcap
    New-Item -ItemType Directory -Force -Path (Join-Path $Root "logs") | Out-Null
    $script = Join-Path $Root "scripts\sentinel.ps1"
    $log = Join-Path $Root "logs\capture.log"
    $early = Join-Path $Root "logs\capture.task.log"
    $run = "`$env:CAPTURE_LOG_FILE = '$log'; & '$script' capture *> '$early'"
    $action = New-ScheduledTaskAction -Execute "powershell.exe" `
        -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"$run`"" -WorkingDirectory $Root
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Capture now starts at boot (task '$TaskName'). Logs: logs\capture.log"
}

function Uninstall-CaptureTask {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed the '$TaskName' task."
}

# -- Notifications -----------------------------------------------------------

function New-RandomText([string] $Alphabet, [int] $Length) {
    $bytes = New-Object byte[] $Length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $Alphabet[$_ % $Alphabet.Length] })
}

function Initialize-Notifications {
    Ensure-DotEnv
    $current = Read-DotEnv
    $lines = [System.Collections.Generic.List[string]](Get-Content .env)
    if (-not $current["NTFY_TOPIC"]) { $lines.Add("NTFY_TOPIC=sentinel-$(New-RandomText '0123456789abcdef' 16)") }
    if (-not $current["NTFY_TOKEN"]) { $lines.Add("NTFY_TOKEN=tk_$(New-RandomText 'abcdefghijklmnopqrstuvwxyz0123456789' 29)") }
    $profileLine = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^COMPOSE_PROFILES=') { $profileLine = $i; break }
    }
    if ($profileLine -lt 0) {
        $lines.Add("COMPOSE_PROFILES=ntfy")
    } elseif (-not (($lines[$profileLine] -replace '^COMPOSE_PROFILES=', '') -split ',' -contains 'ntfy')) {
        $lines[$profileLine] = if ($lines[$profileLine] -eq 'COMPOSE_PROFILES=') { 'COMPOSE_PROFILES=ntfy' } else { "$($lines[$profileLine]),ntfy" }
    }
    if (-not $current.ContainsKey("NTFY_BASE_URL")) { $lines.Add("NTFY_BASE_URL=") }
    Set-Content -Path .env -Value $lines -Encoding ascii
    $port = Get-Setting "NTFY_PORT" "8090"
    $topic = (Read-DotEnv)["NTFY_TOPIC"]
    Write-Host "Added NTFY_TOPIC, NTFY_TOKEN and COMPOSE_PROFILES=ntfy to .env (if they weren't there)."
    Write-Host "Next (README 'Notifications' has the details):"
    Write-Host "  1. In .env, set NTFY_BASE_URL to this machine's address as your phone reaches it,"
    Write-Host "     port $port, and DASHBOARD_BIND=0.0.0.0."
    Write-Host "  2. In config\notifications.local.toml (a copy of notifications.toml), set enabled = true"
    Write-Host "     under [notifications] and [ntfy]."
    Write-Host "  3. Run 'up', then subscribe in the ntfy app: server NTFY_BASE_URL, topic $topic"
    Write-Host "  4. Run 'notify-test'."
}

# -- Commands ----------------------------------------------------------------

$Commands = [ordered]@{
    "demo"           = "Start everything with simulated attacks (no Administrator needed)"
    "demo-stop"      = "Stop the simulated traffic (leaves the dashboard running)"
    "setup"          = "First-time setup: .env and a Python venv for capture"
    "up"             = "Start Redis, Postgres, analyzer, API and dashboard"
    "capture"        = "Capture live packets from CAPTURE_INTERFACE (needs Npcap)"
    "interfaces"     = "List network adapters to choose CAPTURE_INTERFACE from"
    "down"           = "Stop all services"
    "password"       = "Set or reset the dashboard password (also logs everyone out)"
    "restart"        = "Restart the analyzer (after editing config or training a model)"
    "status"         = "Show which services are running"
    "logs"           = "Follow logs from all services"
    "build"          = "Rebuild all images"
    "notify-setup"   = "Set up phone notifications with your own ntfy server"
    "notify-test"    = "Send a test notification to every channel that's turned on"
    "train-collect"  = "Record normal traffic, up to 1 hour (Ctrl+C to stop early and keep it)"
    "train-model"    = "Train the anomaly model on recorded traffic, then run restart"
    "install-task"   = "Run capture at startup (as Administrator)"
    "uninstall-task" = "Stop running capture at startup (as Administrator)"
    "test"           = "Run the Python test suite"
    "clean"          = "Stop everything and delete all stored alerts and images"
}

switch ($Command) {
    "help" {
        Write-Host "SentinelAI"
        Write-Host ""
        foreach ($name in $Commands.Keys) { Write-Host ("  .\scripts\sentinel.ps1 {0,-15} {1}" -f $name, $Commands[$name]) }
    }
    "demo" {
        Ensure-DotEnv
        $env:NAMES_ENABLED = "true"
        Invoke-Compose --profile demo up -d --build
        Write-Host ""
        Write-Host "SentinelAI is running with simulated traffic."
        Write-Host "Open $(Get-DashboardUrl): the first alerts appear within a few seconds."
        Write-Host "Stop the simulated traffic with: .\scripts\sentinel.ps1 demo-stop"
    }
    "demo-stop" { Invoke-Compose --profile demo stop simulator }
    "setup" {
        Ensure-DotEnv
        if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 -m venv .venv } else { & python -m venv .venv }
        if ($LASTEXITCODE -ne 0) { throw "Couldn't make a virtual environment. Install Python 3.12 or newer from python.org." }
        & $Py -m pip install -r requirements-dev.txt
        if ($LASTEXITCODE -ne 0) { throw "pip install failed." }
        Write-Host "Done. Install Npcap from https://npcap.com if you haven't, to capture live traffic."
    }
    "up" {
        Ensure-DotEnv
        Invoke-Compose up -d --build
        Write-Host ""
        Write-Host "Dashboard: $(Get-DashboardUrl)"
        Write-Host "Next, start packet capture in another terminal: .\scripts\sentinel.ps1 capture"
    }
    "capture" { Start-Capture }
    "interfaces" { Show-Interfaces }
    "down" { Invoke-Compose @AllProfiles down }
    "password" {
        Ensure-DotEnv
        Invoke-Compose run --rm dashboard-api python -m dashboard-api.set_password
        try { Invoke-Compose restart dashboard-api *> $null } catch { }
    }
    "restart" { Invoke-Compose restart analyzer }
    "status" { Invoke-Compose @AllProfiles ps }
    "logs" { Invoke-Compose @AllProfiles logs -f }
    "build" { Invoke-Compose @AllProfiles build }
    "notify-setup" { Initialize-Notifications }
    "notify-test" { Invoke-Compose exec notifier python -m notifier.send_test }
    "train-collect" { Require-Venv; & $Py ml-models/train_model.py --collect 3600 }
    "train-model" { Require-Venv; & $Py ml-models/train_model.py --train }
    "install-task" { Install-CaptureTask }
    "uninstall-task" { Uninstall-CaptureTask }
    "test" { Require-Venv; & $Py -m pytest @Rest }
    "clean" { Invoke-Compose @AllProfiles down -v --rmi local }
    default {
        Write-Host "Unknown command '$Command'. Run .\scripts\sentinel.ps1 help for the list."
        exit 1
    }
}
