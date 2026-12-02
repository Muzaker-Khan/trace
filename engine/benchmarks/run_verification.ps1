# The checks a results run stands on, saved beside the results and tied to the exact code by its
# hash. Doesn't need an idle machine, and nothing here touches the source files: the mutation
# check plants its bugs in memory. Needs Redis on port 6380 for the cluster tests.
$engine = Split-Path $PSScriptRoot
$root = Split-Path $engine
$out = Join-Path $root 'results\final-verification'
$py = Join-Path $engine '.venv\Scripts\python.exe'
New-Item -ItemType Directory -Force $out | Out-Null
Set-Location $engine
$env:PYTHONUTF8 = '1'

function Save($file, $command) {
    # cmd.exe does the redirecting: PowerShell 5.1 wraps a program's stderr in error records.
    cmd /c "$command > `"$out\$file`" 2>&1"
    "$(Get-Date -Format HH:mm:ss)  $file  exit $LASTEXITCODE"
}

$hash = & $py -c 'from trace_engine.bench import engine_source_hash; print(engine_source_hash())'
$commit = git rev-parse --short HEAD
"engine_source_hash $hash`r`ncommit $commit`r`nchecked $(Get-Date -Format s)" | Out-File (Join-Path $out 'code_version.txt') -Encoding ascii
"$(Get-Date -Format HH:mm:ss)  engine $hash, commit $commit"

Save 'unit_tests.txt' "`"$py`" -m unittest tests.test_engine tests.test_designs_and_detectors tests.test_integrity_and_minimization tests.test_end_to_end_additions tests.test_carry_rule tests.test_benchmark_resume tests.test_cluster tests.test_inline tests.test_hidden_text tests.test_paid_gateway tests.test_hippo_live"
$env:TRACE_PROPERTY_EXAMPLES = '5000'
Save 'property_tests_5000.txt' "`"$py`" -m unittest tests.test_properties"
Remove-Item Env:TRACE_PROPERTY_EXAMPLES
Save 'mutation_check.txt' "`"$py`" tests\mutation_check.py 2000 `"$out\mutation_check.json`""
Save 'pyflakes.txt' "`"$py`" -m pyflakes trace_engine benchmarks tests"
"$(Get-Date -Format HH:mm:ss)  finished"
