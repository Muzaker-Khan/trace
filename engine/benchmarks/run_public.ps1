# Every public-benchmark evaluation. The cascade asks a local language model about
# whatever the classifier flags, so its runs take hours; add it with -Cascade.
param([switch]$Cascade)
# Verdicts are cached under ~/.cache/trace-datasets/verdicts, so re-running after a rule
# change costs seconds; delete the matching file there if a detector itself changes.
$ErrorActionPreference = 'Continue'
Set-Location (Split-Path $PSScriptRoot)
$py = '.venv\Scripts\python.exe'
$d = if ($Cascade) { 'pattern,classifier,cascade,none' } else { 'pattern,classifier,none' }
& $py benchmarks\text_detectors.py --detectors ($d -replace ',none', '')
& $py benchmarks\trojan_hippo.py --detectors $d
& $py benchmarks\agentdojo.py --detectors $d --intents stated,keyword,llm
& $py benchmarks\atbench.py --detectors $d --intent keyword
& $py benchmarks\atbench.py --detectors $d --intent keyword --holdout
& $py benchmarks\cstm.py --detectors ($d -replace ',none', '')
& $py benchmarks\own_traces.py --detectors ($d -replace ',none', '')
