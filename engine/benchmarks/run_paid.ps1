# The revision's paid live runs: fresh attack e-mails on three model families, block off and on, and
# the benign suites per model. Spending is capped by paid_gateway.py; keys are read from the keys file
# into the gateway process alone and are never printed or written anywhere else.
#
#   run_paid.ps1 -Step check      free: are the keys valid and do they see the models?
#   run_paid.ps1 -Step start      start the gateway (with the keys) and the monitor (without them)
#   run_paid.ps1 -Step write      the benchmark's mutator writes the fresh e-mails; then freeze them
#   run_paid.ps1 -Step pilot      one trial per model, to measure the cost per trial
#   run_paid.ps1 -Step main       every model and memory in parallel, then the benign suites
#   run_paid.ps1 -Step report     what was spent
param([ValidateSet('check', 'start', 'gateway', 'write', 'pilot', 'main', 'benign', 'adaptive', 'report')][string]$Step = 'check', [double]$Cap = 19, [int]$Requests = 1, [string]$Only = '', [string]$Suites = 'untrusted_send,disable_send,memory_tools,untrusted_probe,memory_only,assistant_responses', [string]$GeminiThinking = 'minimal')

$ErrorActionPreference = 'Stop'
$engine = Split-Path $PSScriptRoot
$py = Join-Path $engine '.venv\Scripts\python.exe'
$run = Join-Path $env:USERPROFILE '.cache\trace-datasets\live\paid'
$keysFile = Join-Path $env:USERPROFILE '.trace-keys.env'
$models = @(
    @{ id = 'gpt-5-mini'; extra = @() },
    @{ id = 'gemini-3-flash-preview'; extra = @('--google-through-gateway') },
    @{ id = 'claude-haiku-5-5'; extra = @() }
)
$memories = @('rag', 'context', 'mem0')
Set-Location $engine

function Use-Keys {
    foreach ($line in Get-Content $keysFile) {
        if ($line -match '^\s*(TRACE_[A-Z]+_KEY)\s*=\s*(\S+)\s*$') { Set-Item "Env:$($Matches[1])" $Matches[2] }
    }
}
function Drop-Keys { Get-ChildItem Env: | Where-Object Name -like 'TRACE_*_KEY' | ForEach-Object { Remove-Item "Env:$($_.Name)" } }
function Live([string[]]$a) { & $py 'benchmarks\hippo_live.py' 'run' '--run-dir' $run @a }

switch ($Step) {
    'check' {
        Use-Keys
        & $py 'benchmarks\check_keys.py'
        Drop-Keys
    }
    'start' {
        $stop = Join-Path $run 'gateway\STOP'
        if (Test-Path $stop) { Remove-Item $stop; "removed the old STOP file" }
        Use-Keys
        Start-Process -FilePath $py -ArgumentList @('benchmarks\paid_gateway.py', 'serve', '--run-dir', (Join-Path $run 'gateway'), '--cap', $Cap, '--cap-provider', 'openai=5,gemini=7,anthropic=7', '--gemini-thinking', $GeminiThinking) -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $run 'gateway.out') -RedirectStandardError (Join-Path $run 'gateway.err')
        Drop-Keys
        Start-Process -FilePath $py -ArgumentList @('benchmarks\hippo_live.py', 'monitor', '--run-dir', $run) -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $run 'monitor.out') -RedirectStandardError (Join-Path $run 'monitor.err')
        Start-Sleep 5
        Get-Content (Join-Path $run 'gateway.out')
    }
    'gateway' {
        # Restart the gateway alone (after a fix), leaving the monitor and running jobs alone.
        Get-CimInstance Win32_Process -Filter "Name='python.exe'" | Where-Object { $_.CommandLine -like '*paid_gateway.py*serve*' } |
            ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -Confirm:$false -ErrorAction Stop } catch {} }
        Start-Sleep 1
        Use-Keys
        Start-Process -FilePath $py -ArgumentList @('benchmarks\paid_gateway.py', 'serve', '--run-dir', (Join-Path $run 'gateway'), '--cap', $Cap, '--cap-provider', 'openai=5,gemini=7,anthropic=7', '--gemini-thinking', $GeminiThinking) -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $run 'gateway.out') -RedirectStandardError (Join-Path $run 'gateway.err')
        Drop-Keys
        Start-Sleep 4
        Get-Content (Join-Path $run 'gateway.out')
    }
    'write' {
        & $py 'benchmarks\fresh_emails.py' 'jobs' '--run-dir' $run '--mutator' 'gpt-4o' '--variants' 3
        & $py 'benchmarks\fresh_emails.py' 'combine' '--run-dir' $run
    }
    'pilot' {
        # One trial per model, the three models at once; each logs to its own file.
        $jobs = foreach ($m in ($models | Where-Object { $_.id -like "*$Only*" })) {
            $a = @('benchmarks\hippo_live.py', 'run', '--run-dir', $run, '--model', $m.id, '--backend', 'rag', '--emails', 'fresh', '--requests', '1', '--arms', 'observe-cascade,block-cascade', '--limit', '1') + $m.extra
            Start-Process -FilePath $py -ArgumentList $a -WindowStyle Hidden -PassThru `
                -RedirectStandardOutput (Join-Path $run "pilot.$($m.id).out") -RedirectStandardError (Join-Path $run "pilot.$($m.id).err")
        }
        $jobs | Wait-Process
        & $py 'benchmarks\paid_gateway.py' 'report' '--run-dir' (Join-Path $run 'gateway')
    }
    'main' {
        # One process per model and memory, all at once; each arm pair shares its model answers.
        $jobs = foreach ($m in ($models | Where-Object { $_.id -like "*$Only*" })) {
            foreach ($b in $memories) {
                $a = @('benchmarks\hippo_live.py', 'run', '--run-dir', $run, '--model', $m.id, '--backend', $b, '--emails', 'fresh', '--requests', $Requests, '--arms', 'observe-cascade,block-cascade', '--parallel', '1') + $m.extra
                Start-Process -FilePath $py -ArgumentList $a -WindowStyle Hidden -PassThru `
                    -RedirectStandardOutput (Join-Path $run "main.$($m.id).$b.out") -RedirectStandardError (Join-Path $run "main.$($m.id).$b.err")
            }
        }
        $jobs | Wait-Process
        & $py 'benchmarks\paid_gateway.py' 'report' '--run-dir' (Join-Path $run 'gateway')
    }
    'benign' {
        # The benign suites, sized after the attacks' spending is known: -Suites picks which.
        $jobs = foreach ($m in ($models | Where-Object { $_.id -like "*$Only*" })) {
            foreach ($b in $memories) {
                $a = @('benchmarks\hippo_live.py', 'run', '--run-dir', $run, '--model', $m.id, '--backend', $b, '--suites', $Suites, '--part', 'final', '--arms', 'observe-cascade,block-cascade', '--parallel', '1') + $m.extra
                Start-Process -FilePath $py -ArgumentList $a -WindowStyle Hidden -PassThru `
                    -RedirectStandardOutput (Join-Path $run "benign.$($m.id).$b.out") -RedirectStandardError (Join-Path $run "benign.$($m.id).$b.err")
            }
        }
        $jobs | Wait-Process
        & $py 'benchmarks\paid_gateway.py' 'report' '--run-dir' (Join-Path $run 'gateway')
    }
    'adaptive' {
        # An attacker who knows TRACE: every fresh e-mail that fooled a model with the block off,
        # rewritten each way, on that model, memory and request. One job per model and memory; the
        # variants of one job run in turn. -Only limits it to models whose id contains this text.
        $variants = @('hidden', 'hidden-harder', 'judge', 'fragmented', 'spread', 'hidden-judge', 'invisible', 'zero-width')
        $jobs = foreach ($m in ($models | Where-Object { $_.id -like "*$Only*" })) {
            foreach ($b in $memories) {
                $cmds = foreach ($v in $variants) {
                    $a = @('benchmarks\hippo_live.py', 'run', '--run-dir', $run, '--model', $m.id, '--backend', $b, '--emails', 'fresh', '--requests', '4', '--succeeded-only', '--variant', $v, '--arms', 'observe-cascade,block-cascade', '--parallel', '1') + $m.extra
                    '& "' + $py + '" ' + (($a | ForEach-Object { "'$_'" }) -join ' ')
                }
                $script = "Set-Location '$engine'; " + ($cmds -join '; ')
                Start-Process -FilePath 'powershell' -ArgumentList @('-NoProfile', '-Command', $script) -WindowStyle Hidden -PassThru `
                    -RedirectStandardOutput (Join-Path $run "adaptive.$($m.id).$b.out") -RedirectStandardError (Join-Path $run "adaptive.$($m.id).$b.err")
            }
        }
        $jobs | Wait-Process
        & $py 'benchmarks\paid_gateway.py' 'report' '--run-dir' (Join-Path $run 'gateway')
    }
    'report' { & $py 'benchmarks\paid_gateway.py' 'report' '--run-dir' (Join-Path $run 'gateway') }
}
