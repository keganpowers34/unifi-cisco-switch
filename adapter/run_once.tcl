# manual test runner for IOS tclsh: tclsh flash:unifi/run_once.tcl  (runs N rounds, default 1)
source flash:unifi/gcm.tcl
source flash:unifi/unifi_core.tcl
# IOS exec output has CRLF line ends
proc unifi_cli {cmd} { return [string map [list \r ""] [exec $cmd]] }
proc unifi_config {lines} { eval ios_config $lines }
proc unifi_log {m} { puts "LOG: $m" }
proc unifi_vol_load {} { if {[info exists ::VOLS]} { return $::VOLS }; return "" }
proc unifi_vol_save {s} { set ::VOLS $s }
set rounds 1
if {[info exists argv] && [llength $argv]} { set rounds [lindex $argv 0] }
for {set r 0} {$r < $rounds} {incr r} {
    if {[catch {unifi_run} res]} { puts "ERROR: $res"; puts $::errorInfo; break }
    puts "round $r: $res"
    if {$r < $rounds - 1} { after 10000 }
}
