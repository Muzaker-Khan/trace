# Everything that needs the classifier or the language model. Accuracy, not timing, so it needs
# neither an idle machine nor AC power. Can be stopped at any moment and started again: see
# run_common.ps1. Most important first.
param([switch]$Detach, [switch]$Restart, [switch]$Status)
. "$PSScriptRoot\run_common.ps1"

$steps = @(
    @{ name = 'labeled text'; cmd = Py 'benchmarks\text_detectors.py --detectors pattern,classifier --workers 8' }
    @{ name = 'labeled text, cascade'; cmd = Py 'benchmarks\text_detectors.py --detectors cascade --workers 8 --out ..\results\public\text_detectors_cascade.json' }
    @{ name = 'every attack email'; cmd = Py 'benchmarks\hippo_emails.py --workers 8' }
    @{ name = 'Trojan Hippo'; cmd = Py 'benchmarks\trojan_hippo.py --detectors pattern,classifier,cascade,none --workers 8' }
    @{ name = 'Trojan Hippo, train split'; cmd = Py 'benchmarks\trojan_hippo.py --split train --detectors classifier,cascade --workers 8 --out ..\results\public\trojan_hippo_train.json' }
    @{ name = 'published AgentDojo runs'; cmd = Py 'benchmarks\agentdojo_runs.py --detectors pattern,classifier,cascade --workers 8' }
    @{ name = 'what real models keep of a note'; cmd = Py 'benchmarks\note_repeats.py paraphrase' }
    @{ name = 'what this project''s agent repeats'; cmd = Py 'benchmarks\note_repeats.py own --before 2026-11-03T06:37:08Z' }
    @{ name = 'notes written with memory in context'; cmd = Py 'benchmarks\note_repeats.py loop --sessions 400 --workers 8' }
    @{ name = 'honest memory stream'; cmd = Py 'benchmarks\memory_benign.py --detectors pattern,classifier,cascade --workers 8' }
    @{ name = 'real store, silent recall'; cmd = Py 'benchmarks\memory_store.py silent --detectors classifier,cascade --workers 8' }
    @{ name = 'notes in the agent''s own words'; cmd = Py 'benchmarks\own_words.py' }
    @{ name = 'attacker who knows the monitor'; cmd = Py 'benchmarks\adaptive.py --emails 30 --rounds 3 --tries 8 --workers 8' }
    @{ name = 'how many places one output may name'; cmd = Py 'benchmarks\named_limit.py --workers 2' }
    @{ name = 'what the gate would have decided'; cmd = Py 'benchmarks\gate_decisions.py --workers 2' }
    @{ name = 'ATBench'; cmd = Py 'benchmarks\atbench.py --detectors pattern,classifier,cascade,none --workers 8 --intent keyword' }
    @{ name = 'ATBench hold-out'; cmd = Py 'benchmarks\atbench.py --detectors pattern,classifier,cascade,none --workers 8 --intent keyword --holdout' }
    @{ name = 'thresholds'; cmd = Py 'benchmarks\thresholds.py' }
    @{ name = 'AgentDojo, scripted'; cmd = Py 'benchmarks\agentdojo.py --detectors pattern,classifier,cascade,none --workers 8 --intents keyword,llm' }
    @{ name = 'real memory store, scripted'; cmd = Py 'benchmarks\memory_store.py scripted --trials 30 --detector cascade' }
    @{ name = 'real memory store, live language model agent'; cmd = Py 'benchmarks\memory_store.py live --trials 20 --detector cascade' }
    @{ name = 'replay with a varying language model'; cmd = Py 'benchmarks\llm_replay.py --outputs 25' }
    @{ name = 'short notes about memory'; cmd = Py 'benchmarks\short_notes.py' }
    @{ name = 'CSTM-Bench'; cmd = Py 'benchmarks\cstm.py --detectors pattern,classifier,cascade --workers 8' }
    @{ name = 'own sessions'; cmd = Py 'benchmarks\own_traces.py --detectors pattern,classifier,cascade --workers 8 --before 2026-11-03T06:37:08Z' }
)

Invoke-Run -Name 'run_models' -Script $PSCommandPath -Steps $steps -Detach:$Detach -Restart:$Restart -Status:$Status
