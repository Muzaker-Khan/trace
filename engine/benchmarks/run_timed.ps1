# Everything whose timings are reported, one after another, on an otherwise idle machine.
# Nothing else should run meanwhile. Takes several hours. Timings only count on AC power: this
# waits for AC before every step and repeats a step if the power source changed during it. The
# engine's matrix also checks every run, and its resume keeps what was measured properly.
# Can be stopped at any moment and started again: see run_common.ps1.
param([switch]$Detach, [switch]$Restart, [switch]$Status)
. "$PSScriptRoot\run_common.ps1"

$demo = 'docker rm -f trace-toolhive-host demo-target content-target'
$matrix = {
    $resume = & $Python benchmarks\run_state.py unfinished paper
    $flag = if ($resume) { " --resume `"$resume`"" } else { '' }
    Py "-m trace_engine bench --preset paper --redis redis://127.0.0.1:6380/0$flag"
}
$steps = @(
    @{ name = 'engine matrix'; setup = $demo; cmd = $matrix }
    @{ name = 'integrity cost'; cmd = Py 'benchmarks\integrity_cost.py' }
    @{ name = 'broker failure'; cmd = Py 'benchmarks\broker_failure.py --reps 3' }
    @{ name = 'emulated network'; cmd = Py 'benchmarks\network.py --reps 3' }
    @{ name = 'memory store overhead'; cmd = Py 'benchmarks\memory_store.py overhead --trials 1000' }
    # Git Bash by name: plain `bash` on Windows can resolve to WSL, which may have no distribution.
    @{ name = 'response time'; setup = @($demo, '"C:\Program Files\Git\bin\bash.exe" ..\proxy\start-demo.sh'); settle = 10; cmd = Py 'benchmarks\response_time.py --rounds 15'; cleanup = $demo }
)

Invoke-Run -Name 'run_timed' -Script $PSCommandPath -Steps $steps -Detach:$Detach -Restart:$Restart -Status:$Status -SteadyAC
