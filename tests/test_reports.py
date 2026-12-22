"""Full, change and live reports: decrypt each packet, then check that UniFi gets complete, valid data."""
import json, subprocess
from pathlib import Path
import tnbu

HERE = Path(__file__).parent
KEY = "00112233445566778899aabbccddeeff"
RATES = {"rx_rate", "tx_rate", "rx_rate-max", "tx_rate-max"}


def unique(pairs):
    assert len({k for k, _ in pairs}) == len(pairs), "duplicate JSON key"
    return dict(pairs)


out = subprocess.run(["tclsh", HERE / "reports.tcl"], capture_output=True, text=True)
assert out.returncode == 0 and not out.stderr, out.stderr[:800]
R, size = {}, {}
for line in out.stdout.splitlines():
    kind, _, rest = line.partition(" ")
    if kind == "changed":
        assert rest.split() == ["1", "3"], rest
        continue
    raw = bytes.fromhex(rest)
    head, data = tnbu.decode(raw, KEY)  # fails if the AES-GCM tag is wrong
    assert head["mac"] == "02:00:5e:20:22:40" and head["flags"] == 13
    R[kind], size[kind] = json.loads(data, object_pairs_hook=unique), len(raw)

up = lambda j: {p["port_idx"]: p for p in j["port_table"] if p.get("up")}
macs = lambda p: [m["mac"] for m in p["mac_table"]]

assert len(R["full"]["port_table"]) == 52 and set(up(R["full"])) == {1, 3, 11, 48}
assert R["full"]["model"] == "US48PRO" and R["full"]["ip"] == "192.168.1.2"
for a, b in (("full", "live"), ("delta", "live2")):
    A, B = up(R[a]), up(R[b])
    for n in B:
        # UniFi replaces a port's whole entry with the newest report, so a live report must repeat every field
        assert set(A[n]) == set(B[n]), (b, n, set(A[n]) ^ set(B[n]))
        assert all(A[n][k] == B[n][k] for k in A[n] if k not in RATES | {"mac_table"}), (b, n)
        assert macs(A[n]) == macs(B[n])
    print(f"{b} report carries every field of the {a} report for ports {sorted(B)}")
assert 3 not in up(R["live2"]) and len(macs(up(R["live2"])[1])) < len(macs(up(R["live"])[1]))
assert up(R["live"])[11]["poe_good"] is True and float(up(R["live"])[11]["poe_power"]) > 0
for k in R:
    name = [p["name"] for p in R[k]["port_table"] if p["port_idx"] == 1][0]
    assert name == 'A&B "quoted" back\\slash, end', (k, name)
print("sealed sizes in bytes:", size)
print("PASS reports")
