"""Send commands to the switch's serial console and print the replies.

    python3 console.py [--wait SECONDS] "enable\\r" "show clock\\r" ...

"\\r" is Enter. Each command waits for the prompt, or for SECONDS (default 30).
Serial port: environment variable SERIAL, default /dev/ttyUSB0 (9600 baud). Needs pyserial.
"""
import os
import re
import serial
import sys
import time

args = sys.argv[1:]
wait = 30.0
if args[:1] == ["--wait"]:
    wait = float(args[1])
    args = args[2:]
s = serial.Serial(os.environ.get("SERIAL", "/dev/ttyUSB0"), 9600, timeout=0.3)
PROMPT = re.compile(rb"([A-Za-z0-9_.-]+(\([^)\r\n]*\))?[#>]|\[[^\]\r\n]*\]\? ?|\[confirm\]|--More--)\s*$")
s.read(65536)  # drop old console output
for cmd in args:
    s.write(cmd.replace("\\r", "\r").encode())
    s.flush()
    out = b""
    end = time.time() + wait
    while time.time() < end:
        b = s.read(4096)
        if b:
            out += b
            if PROMPT.search(out[-200:]):
                break
    text = out.decode("latin-1")
    print("\n".join(l for l in text.splitlines() if "changed state to" not in l), flush=True)
