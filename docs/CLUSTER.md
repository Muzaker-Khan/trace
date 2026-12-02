# Running on a real cluster

**Status: not measured.** The experiments so far ran on one laptop. These steps have only been exercised with every process on one machine (`tests/test_cluster.py`), which checks the mechanics and says nothing about performance across machines.

Network behavior was tested with an emulator instead (`benchmarks/network.py`). Running this on separate machines is what would close gap G3.

## What you need

- One machine for the broker, reachable from the others. Open its Redis port only to the cluster: Redis has no authentication by default here.
- One driver machine, which also runs the correlator.
- Any number of worker machines.
- The same commit of this repository on each machine, and `pip install -r engine/requirements.txt`.

Keep the clocks in sync (NTP). Event times come from the workload, so skew doesn't affect the alerts, but it does affect measured latency.

## Steps

**1. Start the broker,** with durable writes:

```
docker run -d --name trace-broker -p 6379:6379 redis:8-alpine \
  redis-server --save "" --appendonly yes --appendfsync always
```

For throughput runs, compare with `--appendfsync everysec` too, and report which one you used.

**2. Start the workers.** Run this once per worker process, on any machine, in any order. Pick a new run name each time, and pass the same `--workers` total everywhere.

```
cd engine
python benchmarks/cluster.py worker --url redis://BROKER:6379/0 --run exp1 --workers 16 --name host3-a
```

**3. Start the driver.** The clock starts when every worker has checked in.

```
cd engine
python benchmarks/cluster.py driver --url redis://BROKER:6379/0 --run exp1 --workers 16 --events 1000000 --strategy summary --out exp1.json
```

The report says whether the alerts were identical to a sequential run. Treat any run where they weren't as a bug.

## What to measure

To close G3, run at 8, 16 and 32 workers, with `--strategy` set to `summary`, `thin` and `central`, three runs of each, alternating strategies. Record:

- throughput, and whether the alerts were identical
- the driver machine's CPU use, which shows if the correlator saturates
- the network's round-trip time

## Removing the broker afterwards

```
docker rm -f trace-broker
```
