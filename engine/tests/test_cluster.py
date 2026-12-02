"""The cluster scripts' mechanics, as separately started OS processes on one machine.
Needs the project's Redis. Says nothing about performance across machines."""

import json
import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ENGINE = Path(__file__).resolve().parents[1]
URL = os.environ.get("TRACE_REDIS_URL", "redis://127.0.0.1:6380/0")


def broker_available() -> bool:
    try:
        from trace_engine.distributed import _redis

        return bool(_redis(URL).ping())
    except Exception:
        return False


@unittest.skipUnless(broker_available(), "needs Redis")
class ClusterScripts(unittest.TestCase):
    def test_separately_started_workers_produce_the_same_alerts(self):
        run = f"t{uuid.uuid4().hex[:8]}"
        common = ["--url", URL, "--run", run, "--workers", "3", "--partitions", "8"]
        script = str(ENGINE / "benchmarks" / "cluster.py")
        workers = [subprocess.Popen([sys.executable, script, "worker", *common, "--name", f"w{i}"], cwd=ENGINE) for i in range(3)]
        try:
            out = subprocess.run([sys.executable, script, "driver", *common, "--events", "4000", "--response-bytes", "200"], cwd=ENGINE, capture_output=True, text=True, timeout=240)
            self.assertEqual(out.returncode, 0, out.stderr[-800:])
            report = json.loads(out.stdout)
            self.assertTrue(report["identical_to_sequential"])
            self.assertEqual(report["workers_seen"], 3)
        finally:
            for w in workers:
                try:
                    w.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    w.kill()


if __name__ == "__main__":
    unittest.main()
