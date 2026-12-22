# Copy this file to config.tcl, fill in your switch's values and put it in flash:unifi/ next to the other files.

# MAC address of the interface that owns the management IP: "show interfaces vlan 1 | include address"
# Do not use the chassis base MAC here, or UniFi shows every client flapping between two switches.
set ::U(mac)       "02:00:5e:20:22:40"
# Chassis base MAC: "show version | include Base"
set ::U(base_mac)  "02:00:5e:20:22:00"

set ::U(ip)        "192.168.1.2"
set ::U(netmask)   "255.255.255.0"

# Port that leads to the UniFi gateway. The adapter never changes this port's mode, native VLAN, PoE or on/off state.
set ::U(uplink)    48

# UniFi controller (plain http, port 8080)
set ::U(inform_url) "http://192.168.1.1:8080/inform"
