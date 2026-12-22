# desktop harness: the adapter with a fake IOS CLI made from recorded (anonymized) show output. No network, no switch.
set TESTS [file dirname [file normalize [info script]]]
set ::U(dir) $TESTS/fixtures
source $TESTS/../adapter/gcm.tcl
source $TESTS/../adapter/unifi_core.tcl
set f [open $TESTS/fixtures/cli.tcl]; array set CLI [read $f]; close $f
set KEY 00112233445566778899aabbccddeeff
array set ST [list inform_url $::U(inform_url) cfgversion x adopted 1 locating 0 anon_id {} authkey $KEY]
set CONFIG {}; set LOG {}; set VOLSTR ""
proc unifi_cli {c} { if {[info exists ::CLI($c)]} { return $::CLI($c) }; return "" }
proc unifi_config {lines} { foreach l $lines { lappend ::CONFIG $l } }
proc unifi_log {m} { lappend ::LOG $m }
proc unifi_vol_load {} { return $::VOLSTR }
proc unifi_vol_save {s} { set ::VOLSTR $s }
proc st_load {} {}
proc st_save {} {}
proc hex {s} { binary scan $s H* h; return $h }
