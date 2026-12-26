"""Run every test group at the same time and save what happened."""
import os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import campaign

GROUPS = [("test_harness.py", c) for c in ("SkipFault", "NoFault", "ZeroFault", "Classifier", "KnownWeakness", "Repeatable")]
GROUPS += [("test_protections.py", "Protections.test_" + n.replace("-", "_")) for n in campaign.LEVELS[3:]]
GROUPS += [("test_boot.py", "NoFaults.test_second_opinion"), ("test_boot.py", "NoFaults.test_every_level_and_setting")]


def one(group):
    began = time.time()
    r = subprocess.run([sys.executable, str(ROOT / "tests" / group[0]), group[1]], capture_output=True, text=True)
    return group, r.returncode == 0, time.time() - began, r.stdout + r.stderr


out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "results/tests.txt")
out.parent.mkdir(parents=True, exist_ok=True)
with ThreadPoolExecutor(max(1, campaign.worker_count() // 2)) as pool:
    done = list(pool.map(one, GROUPS))
lines = [f"{'PASS' if ok else 'FAIL'}  {g[0]:20} {g[1]:40} {s:6.1f} s" for g, ok, s, _ in done]
count = lambda pattern: sum(int(n) for _, _, _, text in done for n in re.findall(pattern, text))
ran, failed, skipped = count(r"Ran (\d+) test"), count(r"(?:failures|errors)=(\d+)"), count(r"skipped=(\d+)")
failed = max(failed, sum(not ok for _, ok, _, _ in done))  # a group that crashed counts too
lines.insert(0, f"{ran - failed - skipped} passed, {failed} failed, {skipped} skipped")
out.write_text("\n".join(lines) + "\n\n" + "\n".join(f"===== {g[0]} {g[1]}\n{text}" for g, _, _, text in done))
print("\n".join(lines))
sys.exit(0 if all(ok for _, ok, _, _ in done) else 1)
