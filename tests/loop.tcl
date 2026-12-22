# runs adapter/loop.tcl for 10 virtual minutes. arg: 1 = the switch's page is open in UniFi (live view), 0 = closed.
# Costs in ms are roughly the ones measured on a WS-C2960X-48LPS-L.
set DIR [file dirname [file normalize [info script]]]
set ADAPTER $DIR/../adapter
set f [open $DIR/fixtures/cli.tcl]; array set CLI [read $f]; close $f
foreach k [array names CLI] {set CLI($k) [string map [list \r ""] $CLI($k)]}
set MODE [lindex $argv 0]; set ::ms 0; set ::vol ""; set ::cmds 0; set ::gen 0; set ::used 0; set ::busy 0
array set COST {"show interfaces status" 7 "show power inline" 8 "show mac address-table dynamic" 5 "show interfaces counters" 9 "show interfaces counters errors" 10 "show processes cpu | include CPU" 19}
proc cost {n} {incr ::ms $n; incr ::busy $n}
rename clock _clock
proc clock {a args} {if {$a eq "seconds"} {return [expr {1797911000+$::ms/1000}]}; return $::ms}
proc after {n args} {incr ::ms $n}
rename exec _exec
set ::EV {}
proc exec {cmd} {
 global CLI
 if {[string match "send log*" $cmd]} {puts "LOG $::ms [string range $cmd 9 150]"; return ""}
 if {[string match "show event*" $cmd]} {return ""}
 incr ::cmds; cost [expr {[info exists ::COST($cmd)]?$::COST($cmd):6}]
 # scripted changes
 if {$::ms>100000 && ![info exists ::d1]} {set ::d1 1; regsub -line {^(Gi1/0/7 .{21})notconnect  } $CLI(show\ interfaces\ status) {\1connected   } CLI(show\ interfaces\ status); lappend ::EV "link $::ms"}
 if {$::ms>160500 && ![info exists ::d2]} {set ::d2 1; append CLI(show\ mac\ address-table\ dynamic) "\n   1    0202.0000.0099    DYNAMIC     Gi1/0/1\n"; lappend ::EV "device $::ms"}
 if {$::ms>220900 && ![info exists ::d3]} {set ::d3 1; regsub -line {^(Gi1/0/20 +auto +)off } $CLI(show\ power\ inline) {\1on  } CLI(show\ power\ inline); lappend ::EV "poe $::ms"}
 if {[info exists CLI($cmd)]} {return [string map [list \n \r\n] $CLI($cmd)]}
 return ""
}
proc ios_config {args} {error refused}
proc socket {args} {error refused}
rename open _open
proc open {f {m r}} {
 if {$f eq "flash:unifi/STOP"} {if {$::ms<600000} {error none}; return [_open /dev/null]}
 error "blocked $f"
}
rename source _source
proc source {f} {
 switch $f {
  flash:unifi/gcm.tcl {uplevel #0 [list _source $::ADAPTER/gcm.tcl]
   rename ks_fill _kf; proc ks_fill {n} {incr ::gen $n; cost [expr {$n*36/10}]; _kf $n}
   rename gcm_seal _gs; proc gcm_seal {k a d} {set b [expr {([string length $d]+15)/16}]; incr ::used $b; cost [expr {$b*25/10}]; _gs $k $a $d}}
  flash:unifi/config.tcl {uplevel #0 [list _source $::DIR/fixtures/config.tcl]}
  flash:unifi/unifi_core.tcl {uplevel #0 [list _source $::ADAPTER/unifi_core.tcl]
   array set ::ST {inform_url http://192.0.2.1:8080/inform cfgversion x adopted 1 locating 0 anon_id {} authkey 00112233445566778899aabbccddeeff}
   proc st_load {} {}; proc st_save {} {}; proc save_config {} {}
   foreach p {unifi_build unifi_build_delta unifi_build_stats} k {full delta live} c {300 200 150} {
     rename $p _$p; proc $p {} "cost $c; set r \[_$p\]; set ::kind $k; return \$r" }
   proc unifi_send {} {cost 35; incr ::ms 60; puts "SEND $::ms [expr {[info exists ::kind]?$::kind:{replay}}] [string length $::U(body)]"; catch {unset ::kind}
     set ::U(interval) [expr {$::MODE?10:76}]; set ::U(last_type) noop; return 0}}
  default {error "blocked $f"}
 }
}
_source $ADAPTER/loop.tcl
foreach e $::EV {puts "EVENT $e"}
puts "TOTAL cmds $::cmds gen $::gen used $::used busy $::busy ms $::ms"
