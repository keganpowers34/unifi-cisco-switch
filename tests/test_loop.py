"""adapter/loop.tcl on a virtual clock: report timing, how fast changes are reported, and no wasted work."""
import collections, subprocess
from pathlib import Path

HERE = Path(__file__).parent
for page_open in (0, 1):
    o = subprocess.run(["tclsh", HERE / "loop.tcl", str(page_open)], capture_output=True, text=True)
    assert o.returncode == 0 and not o.stderr, o.stderr[:900]
    lines = [l.split() for l in o.stdout.splitlines()]
    assert not [l for l in o.stdout.splitlines() if l.startswith("LOG") and "error" in l]
    sends = [(int(l[1]), l[2]) for l in lines if l[0] == "SEND"]
    events = {l[1]: int(l[2]) for l in lines if l[0] == "EVENT"}
    total = [l for l in lines if l[0] == "TOTAL"][0]
    total = dict(zip(total[1::2], map(int, total[2::2])))
    delay = {k: min(t for t, kind in sends if t >= at and kind in ("delta", "full")) - at for k, at in events.items()}
    full = [t for t, kind in sends if kind == "full"]
    print("page", "open" if page_open else "closed", dict(collections.Counter(k for _, k in sends)),
          "| ms until a change is reported:", delay)
    assert set(delay) == {"link", "poe", "device"} and delay["link"] < 2000 and max(delay.values()) < 9000
    assert max(b - a for a, b in zip(full, full[1:])) < 75000, "full report late"
    assert max(b[0] - a[0] for a, b in zip(sends, sends[1:])) < 7000, "UniFi would see a gap"
    if page_open:
        assert total["gen"] < 1.3 * total["used"], "prepares far more keystream than it uses"
print("PASS loop")
