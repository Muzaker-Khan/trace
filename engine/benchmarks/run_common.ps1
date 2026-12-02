# Shared by run_models.ps1 and run_timed.ps1. A run can be cut off at any moment, by a lost
# charger, a shutdown or a closed terminal, and it carries on when started again. A step counts
# as finished only when it exits cleanly. The next start skips those, and the unfinished one
# picks up from its saved verdicts, trials or measurements. If the code changes, finished steps
# are forgotten, so results from different code are never mixed.
#
#   -Detach    run in the background, independent of this terminal
#   -Status    show what is finished and what is left, and change nothing
#   -Restart   forget finished steps first; saved verdicts and trials are kept

$EngineDir = Split-Path $PSScriptRoot
$Python = Join-Path $EngineDir '.venv\Scripts\python.exe'
$StateDir = Join-Path $HOME '.cache\trace-datasets\run-state'

function Py($arguments) { "`"$Python`" $arguments" }

function Invoke-Logged($command, $log) {
    # cmd.exe does the redirecting: in PowerShell 5.1, a native program's stderr sent to a
    # file arrives wrapped in error records.
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo.FileName = 'cmd.exe'
    $p.StartInfo.Arguments = "/c `"$command >> `"$log`" 2>&1`""
    $p.StartInfo.UseShellExecute = $false
    $p.StartInfo.CreateNoWindow = $true
    $p.StartInfo.WorkingDirectory = $EngineDir
    [void]$p.Start()
    $p.WaitForExit()
    $p.ExitCode
}

function Test-OnAC {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus -eq 'Online'
}

function Test-PowerChangedSince($since) {
    $filter = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 105; StartTime = $since }
    [bool](Get-WinEvent -FilterHashtable $filter -MaxEvents 1 -ErrorAction SilentlyContinue)
}

function Invoke-Run {
    param($Name, $Script, $Steps, [switch]$Detach, [switch]$Restart, [switch]$Status, [switch]$SteadyAC, [int]$Passes = 3)

    New-Item -ItemType Directory -Force $StateDir | Out-Null
    Set-Location $EngineDir
    $env:PYTHONUTF8 = '1'
    $env:PYTHONUNBUFFERED = '1'
    $donePath = Join-Path $StateDir "$Name.done"
    $log = Join-Path $StateDir "$Name.log"
    function Write-RunLog($line) { [IO.File]::AppendAllText($log, "$line`r`n") }
    $finished = { param($step) (Test-Path $donePath) -and ((Get-Content $donePath) -contains $step.name) }

    # One benchmark run at a time, whichever script: they would disturb each other.
    $lock = New-Object System.Threading.Mutex($false, 'Global\trace-benchmarks')
    $free = try { $lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $true }

    if ($Status) {
        # The lock, not the process list: a benchmark can outlive the runner that would start the next one.
        "runner: $(if ($free) { 'NOT running' } else { 'running' })"
        foreach ($s in $Steps) { '[{0}] {1}' -f $(if (& $finished $s) { 'x' } else { ' ' }), $s.name }
        if (Test-Path $log) { '--- log'; Get-Content $log -Tail 6 }
        return
    }
    if ($Detach) {
        if ($free) { $lock.ReleaseMutex() }
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Script`"")
        if ($Restart) { $arguments += '-Restart' }
        # Not through WMI: a runner started that way died within minutes, once the WMI
        # host that made it had gone, and left its benchmark running with nothing to follow it.
        $p = Start-Process powershell.exe -ArgumentList $arguments -WindowStyle Hidden -WorkingDirectory $EngineDir -PassThru
        "started, process $($p.Id), log: $log"
        return
    }
    if (-not $free) { 'another benchmark run is going, leaving it alone'; return }

    # Holding the lock means no runner is alive, so a benchmark still going has lost its
    # runner. Its work is saved, and two of them would write to the same files.
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like "*$Python*benchmarks\*" } | ForEach-Object {
        Write-RunLog "--- stopping a benchmark left by a dead runner: process $($_.ProcessId)"
        taskkill /PID $_.ProcessId /T /F 2>$null | Out-Null
    }

    $version = "version $(& $Python benchmarks\run_state.py version)"
    $first = if (Test-Path $donePath) { Get-Content $donePath -TotalCount 1 } else { $null }
    if ($Restart -or $first -ne $version) {
        if ($first) { Write-RunLog "=== restart or code changed: finished steps forgotten" }
        Set-Content -Path $donePath -Value $version -Encoding Ascii
    }
    Write-RunLog "=== $Name started $(Get-Date -Format s), $version"

    # More than one pass, because the usual failure passes: the model server timing out on a
    # throttled machine, or Docker still starting after a reboot.
    for ($pass = 1; $pass -le $Passes; $pass++) {
        $left = @($Steps | Where-Object { -not (& $finished $_) })
        if (-not $left) { break }
        foreach ($s in $left) {
            if ($SteadyAC) {
                if (-not (Test-OnAC)) { Write-RunLog "--- on battery: waiting for AC before $($s.name)" }
                while (-not (Test-OnAC)) { Start-Sleep -Seconds 15 }
            }
            $start = Get-Date
            Write-RunLog "=== $($s.name)  $(Get-Date -Format s)"
            foreach ($c in @($s.setup)) { if ($c) { [void](Invoke-Logged $c $log) } }
            if ($s.settle) { Start-Sleep -Seconds $s.settle }
            $command = if ($s.cmd -is [scriptblock]) { & $s.cmd } else { $s.cmd }
            $code = Invoke-Logged $command $log
            foreach ($c in @($s.cleanup)) { if ($c) { [void](Invoke-Logged $c $log) } }
            if ($code -ne 0) {
                Write-RunLog "--- $($s.name) stopped with exit code $code, will try again"
            } elseif ($SteadyAC -and (Test-PowerChangedSince $start)) {
                Write-RunLog "--- power source changed during $($s.name): its timings don't count, repeating"
            } else {
                Add-Content -Path $donePath -Value $s.name -Encoding Ascii
            }
        }
    }
    $left = @($Steps | Where-Object { -not (& $finished $_) })
    if ($left) {
        Write-RunLog "=== not finished: $(($left | ForEach-Object { $_.name }) -join '; ')"
        exit 1
    }
    Write-RunLog "=== done $(Get-Date -Format s)"
}
