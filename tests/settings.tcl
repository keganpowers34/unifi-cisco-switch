# UniFi settings -> IOS config lines, and the ports that must never be touched
source [file dirname [info script]]/common.tcl
set ::U(dir) [lindex $argv 0]  ;# scratch dir: handle_reply writes last_cfg.txt
set CLI(show\ vlan\ brief) "1    default   active\n20   office    active\n"
rename after _after; proc after {ms} { lappend ::CONFIG "wait $ms" }
proc setparam {sys} {
    set ::CONFIG {}; set ::LOG {}
    set r [handle_reply "\{\"_type\":\"setparam\",\"mgmt_cfg\":\"cfgversion=abc\",\"system_cfg\":\"[join $sys \\n]\"\}"]
    if {$r != 1} { error "setparam not acknowledged" }
    return $::CONFIG
}
proc expect {what got want} {
    if {$got != $want} { error "$what\n got: $got\nwant: $want" }
    puts "ok  $what"
}
set on {}; foreach n {5 11 48} { lappend on switch.port.$n.poe=auto }
expect "first PoE state is only remembered" [setparam $on] {}
expect "PoE off" [setparam {switch.port.5.poe=shutdown switch.port.11.poe=auto switch.port.48.poe=auto}] \
    [list "interface Gi1/0/5" "power inline never" exit]
expect "PoE back on" [setparam $on] [list "interface Gi1/0/5" "power inline auto" exit]
expect "PoE on the uplink is refused" [setparam {switch.port.5.poe=auto switch.port.11.poe=auto switch.port.48.poe=shutdown}] {}
expect "access VLAN" [setparam {switch.port.5.pvid=20}] [list "interface Gi1/0/5" "switchport access vlan 20" exit]
expect "unknown VLAN is refused" [setparam {switch.port.5.pvid=20 switch.port.6.pvid=77}] {}
setparam {switch.port.5.pvid=20}
expect "VLAN on the uplink is refused" [setparam {switch.port.5.pvid=20 switch.port.48.pvid=20}] {}
expect "port off" [setparam {switch.port.5.pvid=20 switch.port.7.opmode=disabled}] [list "interface Gi1/0/7" shutdown exit]
expect "port on" [setparam {switch.port.5.pvid=20}] [list "interface Gi1/0/7" "no shutdown" exit]
expect "turning the uplink off is refused" [setparam {switch.port.5.pvid=20 switch.port.48.opmode=disabled}] {}
set base {switch.vlan.1.id=1 switch.vlan.1.mode=untagged switch.vlan.2.id=20 switch.vlan.2.mode=exclude}
expect "first VLAN membership is only remembered" [setparam $base] {}
expect "tagged VLAN makes a trunk" [setparam [concat $base switch.vlan.2.port.9.mode=tagged switch.vlan.2.port.48.mode=tagged]] \
    [list "interface Gi1/0/48" "switchport trunk allowed vlan add 1,20" exit "interface Gi1/0/9" "switchport trunk native vlan 1" \
        "switchport trunk allowed vlan 1,20" "switchport mode trunk" "spanning-tree portfast edge trunk" exit]
set ::CONFIG {}; set CLI(show\ running-config\ interface\ Gi1/0/11\ |\ include\ power\ inline) ""
handle_reply {{"_type":"cmd","cmd":"power-cycle","port":11}}
expect "power cycle" $::CONFIG [list "interface Gi1/0/11" "power inline never" exit "wait 5000" "interface Gi1/0/11" "power inline auto" exit]
set ::CONFIG {}; handle_reply {{"_type":"cmd","cmd":"power-cycle","port":48}}
expect "power cycle on the uplink is refused" $::CONFIG {}
handle_reply {{"_type":"upgrade","version":"9.9.9.1"}}
expect "firmware update only changes the reported version" "[fwver] $::CONFIG" "9.9.9.1 "
setparam {switch.port.1.name=Desk some.password=hunter2 aaa.key=zzz}
set f [open $::U(dir)/last_cfg.txt]; set saved [read $f]; close $f
expect "secrets are left out of last_cfg.txt" $saved "switch.port.1.name=Desk\n"
puts "PASS settings"
