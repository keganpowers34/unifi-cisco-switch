# unifi-cisco-switch

**Shows a Cisco Catalyst 2960-X in UniFi Network as a USW Pro 48 PoE, and lets UniFi manage its ports.**

It runs entirely on the switch, inside the Tcl interpreter that ships with IOS. There is no firmware to flash and no
extra computer, container or agent to keep running.

<p align="center"><img src="docs/unifi-switch.png" width="392" alt="The Cisco switch in UniFi: port grid, uplink on port 48 and 10.7 of 370 W PoE in use"></p>

## What works

| In UniFi | On the Cisco |
|---|---|
| Port status, speed and live traffic | Read from IOS; updates every 5 s while the switch's page is open |
| Connected devices and topology | From the MAC table and LLDP |
| PoE use per port and in total | Measured watts, not the allocated budget |
| Port VLANs (native and tagged) | Sets access or trunk mode; creates missing VLANs |
| PoE on/off and Power Cycle | `power inline` |
| Port on/off | `shutdown` / `no shutdown` |
| Port names | Shown in UniFi; not written to the switch |

**Not supported:** restarting the switch from UniFi, the Locate light, and firmware updates. Pressing Update only changes
the version number that UniFi displays.

## How it works

```mermaid
flowchart LR
    subgraph SW["Cisco 2960-X"]
        EEM["EEM applet<br/>restarts it if it stops"] --> LOOP["loop.tcl"]
        IOS["IOS show commands"] --> CORE["unifi_core.tcl"]
        LOOP --> CORE
        CORE --> GCM["gcm.tcl<br/>AES-128-GCM"]
        CORE --> CFG["IOS config"]
    end
    GCM -- "status report" --> UNIFI["UniFi Network"]
    UNIFI -- "settings, commands" --> CORE
```

- **Once a minute** it sends a full report.
- **Every 3 seconds** it re-sends that report as a cheap check-in. UniFi's replies carry your setting changes, so they
  reach the switch within a few seconds.
- **When a link, PoE state or device changes** it sends a small report about just that port.
- **While you have the switch's page open** it sends live traffic every 5 seconds.

## Speed

Everything, including the encryption, is plain Tcl on a slow switch CPU. Measured on a WS-C2960X-48LPS-L with three ports
in use:

| Measurement | Result |
|---|---|
| Full report | about 1.4 s, once a minute |
| Adapter CPU, UniFi page closed | about 3.6% |
| Adapter CPU, UniFi page open | about 12.5%, measured without the network send |
| Size of a live update | 1.4 to 1.7 KB |

More active ports mean more work.

## Requirements

- A standalone Catalyst 2960-X with 48 ports plus 4 uplinks (`Gi1/0/1` to `Gi1/0/52`). Developed on a WS-C2960X-48LPS-L
  running IOS 15.2(7)E12. Stacks and 24-port models are not supported.
- UniFi Network reachable from the switch at `http://<controller>:8080`. Tested with Network 11.2.
- `lldp run` on the switch, so UniFi can work out the topology.

## Install

> [!WARNING]
> UniFi gets control of the switch's ports. Back up first: `copy running-config flash:before-unifi.cfg`

**1. Fill in your switch's details**

```sh
cp adapter/config.example.tcl adapter/config.tcl
```

Edit `config.tcl`. The comments say which command shows each value. Set `uplink` to the port that leads to your router: the
adapter never changes that port's mode, native VLAN, PoE or on/off state.

**2. Copy the files to the switch**

On your computer:

```sh
cd adapter && python3 -m http.server 8000
```

On the switch:

```
mkdir flash:unifi
copy http://<your-computer>:8000/config.tcl flash:unifi/config.tcl
copy http://<your-computer>:8000/gcm.tcl flash:unifi/gcm.tcl
copy http://<your-computer>:8000/unifi_core.tcl flash:unifi/unifi_core.tcl
copy http://<your-computer>:8000/loop.tcl flash:unifi/loop.tcl
copy http://<your-computer>:8000/run_once.tcl flash:unifi/run_once.tcl
```

**3. Try it once**

```
tclsh flash:unifi/run_once.tcl
```

`pending adoption (404)` is the right answer at this point: UniFi has seen the switch and is waiting for you.

**4. Keep it running**

Paste [`ios/unifi-loop.cfg`](ios/unifi-loop.cfg) in configuration mode, then `write memory`.

**5. Adopt it**

The switch appears in UniFi under Devices as a USW Pro 48 PoE. Click Adopt. The first time UniFi sends its settings, VLAN
and PoE settings are only remembered; a port changes when you next change it in UniFi.

## Everyday use

| To | Do |
|---|---|
| See what it is doing | `show logging \| include UNIFI` |
| Check it is running | `show event manager policy active` |
| Stop it | `copy running-config flash:unifi/STOP` (any file with that name works) |
| Start it again | `delete flash:unifi/STOP`, then wait up to 60 s |
| Update it | `HOST=<your-computer> tools/push.sh adapter/unifi_core.tcl` (serial console, checks every MD5) |
| Remove it | `no event manager applet UNIFI-LOOP`, then delete `flash:unifi` and remove the device in UniFi |

`flash:unifi/state.txt` holds the adoption key. Keep it private, and don't copy it to a second switch.

## Files

| File | What it does |
|---|---|
| `adapter/unifi_core.tcl` | Reads the switch, builds reports, applies UniFi's settings |
| `adapter/gcm.tcl` | AES-128-GCM in Tcl, tuned for the 32-bit Tcl 8.3 in IOS |
| `adapter/loop.tcl` | Decides what to send and when |
| `adapter/run_once.tcl` | Single test round with visible output |
| `ios/unifi-loop.cfg` | EEM applet that starts it and keeps it running |
| `tools/` | Update script and serial console helper |
| `tests/` | Run on any computer against recorded, anonymized switch output |

```sh
pip install -r tests/requirements.txt   # also needs tclsh
tests/run.sh
```

## Known limits

- **UniFi's replies are decrypted, but their authentication tag is not checked.** Someone already on your network could
  tamper with a settings change on its way to the switch. Use this on a network you trust.
- **First-time adoption with this version is untested.** The switch it was developed on was adopted by an earlier Python
  prototype, and the adoption was carried over.
- **`config.tcl` is newer than the copy running on that switch.** The two produce identical reports in tests, but this exact
  version has not been installed on a switch yet.

---

Not affiliated with or supported by Cisco or Ubiquiti. The access point version is
[unifi-cisco-ap](https://github.com/keganpowers34/unifi-cisco-ap).
