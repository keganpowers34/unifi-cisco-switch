# loop.tcl - long-running UniFi informer, started by EEM applet UNIFI-LOOP (watchdog every 60 s).
# Only one copy runs: a new start exits at once if another UNIFI-LOOP is already active.
# Stop it: put any file at flash:unifi/STOP (it exits within a few seconds); delete STOP and it restarts.
#
# Timing: a full report (collect + compress + encrypt) costs ~1-1.5 s of this switch's CPU, so it is rebuilt once
# a minute, or at once when the controller sent something. When a port's link, PoE or device list changes, a small
# report with just that port goes out right away. In between, the same sealed report is re-posted every 3 s - that
# is how UniFi changes (VLAN, PoE, power-cycle, names) reach the switch within a few seconds.
source flash:unifi/gcm.tcl
source flash:unifi/unifi_core.tcl
# IOS exec output has CRLF line ends: strip CR so "$" anchors in the -line regexps match
proc unifi_cli {cmd} { return [string map [list \r ""] [exec $cmd]] }
# ios_config silently drops lines when handed a long list: apply one block (up to "exit") per call
proc unifi_config {lines} {
    set blk {}
    foreach l $lines {
        lappend blk $l
        if {$l == "exit"} { eval ios_config $blk; set blk {} }
    }
    if {[llength $blk]} { eval ios_config $blk }
}
set ::uz_last ""
proc unifi_log {m} {
    if {$m == $::uz_last} return
    set ::uz_last $m
    regsub -all {["?]} $m "" m
    catch {exec "send log 6 UNIFI: [string range $m 0 200]"}
}
set ::uz_vol ""
proc unifi_vol_load {} { return $::uz_vol }
proc unifi_vol_save {s} { set ::uz_vol $s }
proc stop_requested {} {
    if {[catch {open flash:unifi/STOP r} f]} { return 0 }
    close $f
    return 1
}

set act ""
catch {set act [exec "show event manager policy active"]}
if {[regexp -all {UNIFI-LOOP} $act] > 1} { return }
if {[stop_requested]} { return }
unifi_log "informer started"
set ::U(interval) 60
set sig ""
set msig ""
set need_build 1
set fresh 1
set need_delta 0
set ::U(defer_save) 1
set ::U(dirty) 0
array set K {builds 0 build_ms 0 polls 0 poll_ms 0 t0 0 r_got 0 r_due 0 r_link 0 r_mac 0}
# keystream blocks the next report of each kind needs. Every report starts a new IV and drops what is left of the
# keystream, so preparing more than that is wasted CPU (a shortfall is made up while sealing).
array set KW {full 380 live 380}
proc body_blocks {} { return [expr {([string length $::U(body)] - 40) / 16 + 4}] }
set chk 0
set iv 60
set K(t0) [clock seconds]
while {1} {
    if {$need_build} {
        set tb [clock clicks -milliseconds]
        if {[catch {unifi_build} err]} { unifi_log "build error: [lindex [split $err \n] 0]" } else { set KW(full) [body_blocks] }
        incr K(builds); incr K(build_ms) [expr {[clock clicks -milliseconds] - $tb}]
        catch {set sig [quick_sig]}
        catch {set msig [mac_sig]}
        set need_build 0
        set fresh 1
    }
    if {$need_delta && !$need_build} {
        # link/PoE/device change: send just the changed ports right away, full report ~10 s later
        if {[catch {unifi_build_delta} chg]} { unifi_log "delta error: [lindex [split $chg \n] 0]"; set need_build 1; continue }
        catch {set sig [quick_sig]}
        catch {set msig [mac_sig]}
        set ::U(built) [expr {[clock seconds] - 50}]
        incr K(r_link)
        set fresh 1
    }
    set need_delta 0
    if {![info exists ::U(body)]} { after 5000; set need_build 1; continue }
    set got 0
    set tp [clock clicks -milliseconds]
    # between full reports send a fresh small stats report (live counters/rates) instead of a replay
    # (only while the live view is open = controller interval <= 10; otherwise re-post the sealed body, cheap)
    set live [expr {[string is integer -strict $::U(interval)] && $::U(interval) <= 10}]
    if {$fresh} {
        set fresh 0
    } elseif {$live} {
        # full report due: send that instead of a live report followed by a full one
        if {[clock seconds] - $::U(built) >= $iv} { incr K(r_due); set need_build 1; continue }
        if {[catch {unifi_build_stats} err]} { unifi_log "stats error: [lindex [split $err \n] 0]" } else { set KW(live) [body_blocks] }
    }
    if {[catch {unifi_send} got]} { unifi_log "send error: [lindex [split $got \n] 0]"; set got 0; after 3000 }
    if {[stop_requested]} {
        if {$::U(dirty)} { catch {unifi_cli "write memory"} }
        unifi_log "stopped (flash:unifi/STOP present)"
        break
    }
    # live counters ride on the stats reports, so the full report only needs to run once a minute (iv, set above)
    incr K(polls); incr K(poll_ms) [expr {[clock clicks -milliseconds] - $tp}]
    if {[clock seconds] - $K(t0) >= 300} {
        set ::uz_last ""
        unifi_log "stats 5min: $K(builds) reports avg [expr {$K(build_ms) / ($K(builds) + 0.001) / 1000.0}] s, $K(polls) polls avg [expr {$K(poll_ms) / ($K(polls) + 0.001)}] ms, interval $::U(interval); rebuild reasons: controller $K(r_got) timer $K(r_due) link $K(r_link) mac $K(r_mac); last reply $::U(last_type)"
        array set K {builds 0 build_ms 0 polls 0 poll_ms 0 r_got 0 r_due 0 r_link 0 r_mac 0}
        set K(t0) [clock seconds]
    }
    if {[clock seconds] < $::U(built)} { set ::U(built) [clock seconds] }
    if {[clock seconds] < $K(t0)} { set K(t0) [clock seconds] }
    if {$got || [clock seconds] - $::U(built) >= $iv} {
        if {$got} { incr K(r_got) } else { incr K(r_due) }
        set need_build 1
        continue
    }
    # until the next poll: watch link state every ~1 s and PoE state every ~3 s (rebuild at once on change), watch
    # the MAC table (device joined/left/moved; rebuild if the last report is >5 s old) and spend spare time
    # precomputing the next report's encryption keystream so a rebuild is ready ~1.5 s sooner.
    # next send: a live report (~0.9 s of CPU: everything UniFi shows about the active ports) every 5 s while
    # the live view is open, otherwise a cheap replay poll every 3 s
    set gap [expr {$live ? 5000 : 3000}]
    set until [expr {$tp + $gap}]
    set nextcheck 0
    # what the next report will be: a full one if that is due by then or no live view is open
    set want $KW(full)
    if {$live && [clock seconds] + $gap / 1000 - $::U(built) < $iv} { set want $KW(live) }
    while {[clock clicks -milliseconds] < $until && !$need_build && !$need_delta} {
        # deferred "write memory" once UniFi changes have settled for 5 s
        if {$::U(dirty) && [clock seconds] - $::U(dirty) >= 5} {
            set ::U(dirty) 0
            if {[catch {unifi_cli "write memory"} err]} { unifi_log "save error: $err" } else { unifi_log "saved to startup-config" }
        }
        # wall-clock based: if NTP steps the clock back, do not wait out the jump
        if {$until - [clock clicks -milliseconds] > $gap + 500} break
        if {[info exists ::KS(j0)] && [ks_level] < $want} { ks_fill 12 } else { after 300 }
        if {[clock clicks -milliseconds] < $nextcheck} continue
        set nextcheck [expr {[clock clicks -milliseconds] + 1000}]
        # link state every time; PoE and the MAC table every third time, or at once when the link state moved
        if {[incr chk] % 3} {
            set nsig ""
            catch {set nsig [unifi_cli "show interfaces status"]}
            if {$nsig != "" && [string equal -length [string length $nsig] $nsig $sig]} continue
        }
        set nsig ""
        catch {set nsig [quick_sig]}
        if {$nsig != $sig} { set need_delta 1; break }
        if {[clock seconds] - $::U(built) > 5} {
            set nm ""
            catch {set nm [mac_sig]}
            if {$nm != $msig} { set need_delta 1; incr K(r_mac); break }
        }
    }
}
