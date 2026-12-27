"""Regression check for CI, no cluster needed. Exits 1 if any expected result changes."""
import sys, yaml, subprocess
sys.path.insert(0, "src"); sys.path.insert(0, ".")
from testgen import offline_eval as oe

bad = 0
for mode in ("generated", "independent"):
    n = ok = 0
    for path, _, expected in oe.load_cases(mode):
        scan, tns, ans = oe.docs_to_scan([d for d in yaml.safe_load_all(open(path)) if d])
        n += 1; ok += oe.cfg_full(scan, tns, ans) == expected
    print(f"{mode}: {ok}/{n} correct")
    if ok != n or n == 0:
        bad = 1
out = subprocess.run([sys.executable, "src/testgen/attribution_unit.py"], capture_output=True, text=True).stdout
print(out.strip().splitlines()[-1])
if "10/10 agree" not in out:
    bad = 1
sys.exit(bad)
