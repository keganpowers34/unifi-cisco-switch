"""adapter/gcm.tcl (AES-128-GCM in plain Tcl) against the Python cryptography library."""
import os, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
key = "0123456789abcdef0123456789abcdef"
iv = bytes(range(16))
aad = b"TNBU\x00\x00\x00\x01" + bytes(32)
ok = True
for n in (1, 15, 16, 17, 100, 1000):
    pt = bytes((i * 7 + 3) & 255 for i in range(n))
    want = AESGCM(bytes.fromhex(key)).encrypt(iv, pt, aad).hex()
    tcl = f"""source {HERE}/../adapter/gcm.tcl
set iv [binary format H* {iv.hex()}]
set aad [binary format H* {aad.hex()}]
set pt [binary format H* {pt.hex()}]
set ct [gcm_crypt {key} $iv $aad $pt]
binary scan $ct H* h
puts $h
set back [gcm_crypt {key} $iv $aad [string range $ct 0 end-16] 1]
puts [string equal $back $pt]
"""
    out = subprocess.run(["tclsh"], input=tcl, capture_output=True, text=True)
    got = out.stdout.split()
    good = bool(got) and got[0] == want and got[1] == "1"
    ok &= good
    print(n, "OK" if good else f"FAIL want {want[:40]} got {out.stdout[:80]} {out.stderr[:300]}")

# gcm_seal (precomputed keystream path) must match too, incl. a second message with a fresh IV
tcl = f"""source {HERE}/../adapter/gcm.tcl
foreach n {{0 5 16 33 1000}} {{
  set pt [string range [string repeat abcdefghijklmnopqrstuvwxyz0123456789 40] 0 [expr {{$n-1}}]]
  set iv [ks_iv {key}]
  ks_fill 3
  set ct [gcm_seal {key} AADxx $pt]
  binary scan $iv H* ivh; binary scan $ct H* cth
  puts "$n $ivh $cth"
}}
"""
out = subprocess.run(["tclsh"], input=tcl, capture_output=True, text=True)
for line in out.stdout.split("\n"):
    if not line.strip(): continue
    n, ivh, cth = line.split()
    pt = (b"abcdefghijklmnopqrstuvwxyz0123456789" * 40)[:int(n)]
    want = AESGCM(bytes.fromhex(key)).encrypt(bytes.fromhex(ivh), pt, b"AADxx").hex()
    print("seal", n, "OK" if want == cth else "FAIL")
    ok &= want == cth
if out.stderr: print(out.stderr[:500])
print("PASS crypto" if ok else "FAIL crypto")
sys.exit(0 if ok else 1)
