# unifi_core.tcl - the Cisco 2960-X presents itself to UniFi as a USW-Pro-48-PoE (US48PRO).
# Runs ON the switch (IOS tclsh / EEM, Tcl 8.3.4). One call of unifi_run = one inform round:
#   collect (IOS show commands) -> JSON -> snappy -> AES-GCM -> HTTP POST -> apply the controller's answer.
# Tcl 8.3 rules followed: no dict/lassign/lset/{*}; ints are 32-bit, so counters stay strings and any
# counter math goes through doubles.
#
# Host glue expected (defined by the runner): unifi_cli <cmd> -> output, unifi_config <list of lines>,
# unifi_vol_load / unifi_vol_save (volatile state between runs), unifi_log <msg>.

if {![info exists ::U(dir)]} { set ::U(dir) "flash:unifi" }
set ::U(model) "US48PRO"
set ::U(version) "7.6.11.17272"   ;# = newest US48PRO in the controller catalog (no "update available")
set ::U(bootrom) "unifi-v1.6.6.75-gf5e5e1b0"
set ::U(uplink) 48
set ::U(inform_url) "http://192.168.1.1:8080/inform"
set ::U(volts) 53.0
set ::U(default_key) "ba86f2bbe107c7c57eb5f2690775c712"
set ::U(last_type) ""
set ::U(zs_hit) 0
set ::U(zs_miss) 0
set ::U(zfail) 0
set ::U(live) "false|"

# ---------------------------------------------------------------- this switch's own values (see config.example.tcl)
if {[catch {source "$::U(dir)/config.tcl"} err]} { error "$::U(dir)/config.tcl: $err - copy config.example.tcl to config.tcl and fill it in" }
foreach k {mac base_mac ip netmask} { if {![info exists ::U($k)]} { error "config.tcl does not set ::U($k)" } }
foreach k {mac base_mac} {
    set ::U($k) [string tolower $::U($k)]
    if {![regexp {^([0-9a-f][0-9a-f]:)+[0-9a-f][0-9a-f]$} $::U($k)] || [string length $::U($k)] != 17} { error "config.tcl: ::U($k) must look like 02:00:5e:20:22:40" }
}
# the switch's own addresses (first five bytes, IOS notation) are left out of the device lists
regsub -all : $::U(mac) "" k
set ::U(own_prefix) "[string range $k 0 3].[string range $k 4 7].[string range $k 8 9]"

# ---------------------------------------------------------------- persistent state (flash, written on change)
proc st_load {} {
    global ST
    catch {unset ST}
    array set ST {adopted 0 authkey "" cfgversion "?" anon_id "" locating 0}
    set ST(inform_url) $::U(inform_url)
    set ST(authkey) $::U(default_key)
    foreach fn {state.txt state.bak} {
        if {[catch {open "$::U(dir)/$fn" r} f]} continue
        set data [read $f]
        close $f
        # a complete file ends with the #end marker (guards against a write cut short)
        set i [string last "#end" $data]
        if {$i < 0} { unifi_log "$fn incomplete, trying the backup"; continue }
        if {[catch {array set ST [string range $data 0 [expr {$i - 1}]]}]} { unifi_log "$fn unreadable"; continue }
        break
    }
    set ::U(st_sig) [st_sig]
}
proc st_sig {} {
    global ST
    set out ""
    foreach k [lsort [array names ST]] { append out $k=$ST($k)\n }
    return $out
}
proc st_save {} {
    global ST
    set sig [st_sig]
    if {$sig == $::U(st_sig)} return
    foreach fn {state.txt state.bak} {
        set f [open "$::U(dir)/$fn" w]
        puts -nonewline $f "[array get ST]\n#end\n"
        close $f
    }
    set ::U(st_sig) $sig
}

# ---------------------------------------------------------------- helpers
proc jstr {s} { return "\"[string map {\\ \\\\ \" \\\" \n \\n \r \\r \t \\t} $s]\"" }
proc w0 {line} {
    set w ""
    regexp {^(\S+)} $line -> w
    return $w
}
proc words {line} { return [regexp -all -inline {\S+} $line] }
# firmware version we report: the catalog's newest, or whatever UniFi last "upgraded" us to
proc fwver {} {
    global ST
    if {[info exists ST(fwver)] && [regexp {^[0-9][0-9.]+$} $ST(fwver)]} { return $ST(fwver) }
    return $::U(version)
}
proc jbool {b} { if {$b} { return true } else { return false } }
proc dotmac {m} {
    # 0200.5e20.2240 -> 02:00:5e:20:22:40
    set h [string tolower [string map {. "" : "" - ""} $m]]
    if {[string length $h] != 12} { return "" }
    return "[string range $h 0 1]:[string range $h 2 3]:[string range $h 4 5]:[string range $h 6 7]:[string range $h 8 9]:[string range $h 10 11]"
}
proc portnum {ifname} {
    if {[regexp {^Gi1/0/([0-9]+)$} $ifname -> n]} { return $n }
    return 0
}
# ---------------------------------------------------------------- collect
proc init_port_status {out} {
    global P
    catch {unset P}
    # Only restore the status fields and zero defaults; never cache live counters.
    if {[info exists ::U(statusText)] && [string equal $out $::U(statusText)]} {
        array set P $::U(statusDefaults)
        return
    }
    set P(ports) {}
    # status: fixed columns (status field starts at column 29); one regexp per port-number width
    set m [concat [regexp -all -inline -line {^Gi1/0/([0-9])   .{19}(\S+) +(\S+) +(\S+) +(\S+)} $out] \
                  [regexp -all -inline -line {^Gi1/0/([0-9][0-9])  .{19}(\S+) +(\S+) +(\S+) +(\S+)} $out]]
    set zero {}
    foreach k {desc ioct iu im ib ooct ou om ob rerr terr tdisc} { lappend zero $k 0 }
    foreach {- n stt vlan dup spd} $m {
        if {$n > 52} continue
        lappend P(ports) $n
        set up [expr {$stt == "connected"}]
        set P($n,up) $up
        set P($n,admin) [expr {$stt != "disabled"}]
        set P($n,vlan) $vlan
        set P($n,full) [string match *full $dup]
        set s 0
        regexp {[0-9]+} $spd s
        if {!$up} { set s 0 } elseif {$s != 10 && $s != 100 && $s != 1000 && $s != 10000} { set s 1000 }
        set P($n,speed) $s
        foreach {k v} $zero { set P($n,$k) $v }
        set P($n,desc) ""
    }
    set P(ports) [lsort -integer $P(ports)]
    if {![info exists ::U(portList)] || ![string equal $P(ports) $::U(portList)]} {
        foreach k {ctrRest errText poeText polText} { catch {unset ::U($k)} }
        set ::U(portList) $P(ports)
    }
    set ::U(statusDefaults) [array get P]
    set ::U(statusText) $out
}
# "show interfaces counters": find the In and Out row of the given ports (ascending) by string search, ~5 ms
# per port against ~180 ms for a regexp over all 104 rows. Returns {n a ea b eb in-counts out-counts ...}
# with a..ea / b..eb = where the rows sit; ports without two well-formed rows are left out.
proc counter_seek {out ports} {
    set res {}
    set in [string first InOctets $out]
    set mid [string first OutOctets $out]
    if {$in < 0 || $mid < $in} { return $res }
    set re {^Gi1/0/[0-9]+ +([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) *\r?$}
    foreach n $ports {
        set key "\nGi1/0/$n "
        set a [string first $key $out $in]
        if {$a < 0 || $a > $mid} continue
        set b [string first $key $out $mid]
        if {$b < 0} continue
        incr a; incr b
        set ea [string first \n $out $a]
        set eb [string first \n $out $b]
        if {$eb < 0} { set eb [string length $out] }
        if {![regexp $re [string range $out $a [expr {$ea - 1}]] - ia ib ic id]} continue
        if {![regexp $re [string range $out $b [expr {$eb - 1}]] - oa ob oc od]} continue
        lappend res $n $a $ea $b $eb $ia $ib $ic $id $oa $ob $oc $od
    }
    return $res
}
# full-report counters when only a few ports are up: search their rows, and reuse the parsed rows of the
# other ports while the rest of the table is byte-identical. Returns 0 = caller has to parse everything.
proc counters_cached {out ups} {
    global P
    catch {unset ::U(ctrNew)}
    if {[llength $ups] > 16} { return 0 }
    set rows [counter_seek $out $ups]
    if {[llength $rows] != 13 * [llength $ups]} { return 0 }
    set r1 ""; set r2 ""
    set p1 0; set p2 -1
    foreach {n a ea b eb ia ib ic id oa ob oc od} $rows {
        if {$a < $p1 || $b < $p2} { return 0 }
        if {$p2 < 0} { set p2 [string first OutOctets $out] }
        append r1 [string range $out $p1 [expr {$a - 1}]]; set p1 $ea
        append r2 [string range $out $p2 [expr {$b - 1}]]; set p2 $eb
    }
    if {$p2 < 0} { set rest $out } else {
        append r1 [string range $out $p1 [expr {[string first OutOctets $out] - 1}]]
        set rest "$r1$r2[string range $out $p2 end]"
    }
    if {![info exists ::U(ctrRest)] || ![string equal $rest $::U(ctrRest)]} {
        set ::U(ctrNew) $rest
        return 0
    }
    array set P $::U(ctrPairs)
    foreach {n a ea b eb ia ib ic id oa ob oc od} $rows {
        set P($n,ioct) $ia; set P($n,iu) $ib; set P($n,im) $ic; set P($n,ib) $id
        set P($n,ooct) $oa; set P($n,ou) $ob; set P($n,om) $oc; set P($n,ob) $od
    }
    return 1
}
proc collect {} {
    global P
    init_port_status [unifi_cli "show interfaces status"]
    # bulk regexps (one C-speed pass per command; per-line Tcl loops cost ~3 ms/line on this CPU)
    # Read every time; reuse only the parsed rows, not port membership.
    set descText [unifi_cli "show interfaces description"]
    if {![info exists ::U(descText)] || ![string equal $descText $::U(descText)]} {
        set rows {}
        foreach {- line n} [regexp -all -inline -line {^(Gi1/0/([0-9]+) [^\n]*)$} $descText] {
            lappend rows $n [string trim [string range $line 55 end]]
        }
        set ::U(descRows) $rows
        set ::U(descText) $descText
    }
    foreach {n desc} $::U(descRows) {
        if {[info exists P($n,up)]} { set P($n,desc) $desc }
    }
    # counters: the In table comes first, then the Out table (same port order)
    set out [unifi_cli "show interfaces counters"]
    set ups {}
    foreach n $P(ports) { if {$P($n,up)} { lappend ups $n } }
    if {![counters_cached $out $ups]} {
        set seen {}
        foreach {- n a b c d} [regexp -all -inline -line {^Gi1/0/([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) *$} $out] {
            if {![info exists P($n,up)]} continue
            if {[lsearch -exact $seen $n] < 0} {
                lappend seen $n
                set P($n,ioct) $a; set P($n,iu) $b; set P($n,im) $c; set P($n,ib) $d
            } else {
                set P($n,ooct) $a; set P($n,ou) $b; set P($n,om) $c; set P($n,ob) $d
            }
        }
        if {[info exists ::U(ctrNew)]} {
            set pairs {}
            foreach n $P(ports) {
                if {$P($n,up)} continue
                foreach k {ioct iu im ib ooct ou om ob} { lappend pairs $n,$k $P($n,$k) }
            }
            set ::U(ctrPairs) $pairs
            set ::U(ctrRest) $::U(ctrNew)
            unset ::U(ctrNew)
        }
    }
    # The next tables rarely change: read them every time, reuse the parsed rows while the text is identical.
    # errors: first table has exactly 6 numbers (Align FCS Xmit Rcv UnderSize OutDiscards)
    set out [unifi_cli "show interfaces counters errors"]
    if {![info exists ::U(errText)] || ![string equal $out $::U(errText)]} {
        set pairs {}
        foreach {- n al fcs xm rc us od} [regexp -all -inline -line {^Gi1/0/([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) +([0-9]+) *$} $out] {
            if {![info exists P($n,up)]} continue
            lappend pairs $n,terr $xm $n,rerr $rc $n,tdisc $od
        }
        set ::U(errPairs) $pairs
        set ::U(errText) $out
    }
    array set P $::U(errPairs)
    # PoE: admin/oper/class from "show power inline", measured watts from "police"
    set out [unifi_cli "show power inline"]
    if {![info exists ::U(poeText)] || ![string equal $out $::U(poeText)]} {
        catch {unset ::U(polText)}
        set tot 370
        if {[regexp -line {^1 +([0-9.]+) +[0-9.]+ +[0-9.]+} $out -> av]} { set tot [expr {int($av)}] }
        set pairs [list poe_total $tot]
        foreach {- n adm oper cls} [regexp -all -inline -line {^Gi1/0/([0-9]+) +(\S+) +(\S+) +[0-9.]+ +.*? +(\S+) +[0-9.]+ *$} $out] {
            if {$n > 48 || ![info exists P($n,up)]} continue
            if {![string is integer -strict $cls]} { set cls "" }
            lappend pairs $n,poe_admin [expr {$adm != "off"}] $n,poe_on [expr {$oper == "on"}] $n,poe_class $cls $n,poe_w 0.0
        }
        set ::U(poePairs) $pairs
        set ::U(poeText) $out
    }
    array set P $::U(poePairs)
    set out [unifi_cli "show power inline police"]
    if {![info exists ::U(polText)] || ![string equal $out $::U(polText)]} {
        set pairs {}
        foreach {- n w} [regexp -all -inline -line {^Gi1/0/([0-9]+) .* ([0-9.]+|n/a) *$} $out] {
            if {[info exists P($n,poe_on)] && [string is double -strict $w]} { lappend pairs $n,poe_w $w }
        }
        set ::U(polPairs) $pairs
        set ::U(polText) $out
    }
    array set P $::U(polPairs)
    # MAC table (skip the Cisco's own MACs and multicast: 2nd hex digit odd)
    foreach {- vl m n} [regexp -all -inline -line {^ *([0-9]+) +([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}) +\S+ +Gi1/0/([0-9]+)} \
                            [unifi_cli "show mac address-table dynamic"]] {
        if {[string match "$::U(own_prefix)*" $m] || [string first [string index $m 1] 13579bdf] >= 0} continue
        lappend P($n,macs) [list [dotmac $m] $vl]
    }
    # LLDP neighbours
    set P(lldp) {}
    foreach blk [split [string map [list "------------------------------------------------" \x01] \
                                        [unifi_cli "show lldp neighbors detail"]] \x01] {
        if {![regexp {Local Intf: (\S+)} $blk -> li]} continue
        set n [portnum $li]
        if {!$n} continue
        set ch ""; set pid ""; set pd ""; set sd ""
        regexp {Chassis id: (\S+)} $blk -> ch
        regexp {Port id: (\S+)} $blk -> pid
        regexp {Port Description: ([^\r\n]*)} $blk -> pd
        regexp {System Description: *\r?\n([^\r\n]*)} $blk -> sd
        if {[dotmac $ch] != ""} { set ch [dotmac $ch] }
        if {[regexp {^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$} $pid]} { set pid [dotmac $pid] }
        lappend P(lldp) [list $n $ch $pid [string trim $pd] [string trim $sd]]
    }
    # system
    set P(cpu) 0
    regexp {five seconds: ([0-9]+)%} [unifi_cli "show processes cpu | include CPU"] -> P(cpu)
    set P(mem_total) 0; set P(mem_used) 0
    # "show memory statistics" costs ~2 s of CPU on this switch: refresh it every 5 minutes only
    if {![info exists ::U(mem_t)] || [clock seconds] - $::U(mem_t) > 300} {
        set ::U(mem) {0 0}
        if {[regexp {Processor\s+\S+\s+([0-9]+)\s+([0-9]+)} [unifi_cli "show memory statistics | include Processor"] -> a b]} {
            set ::U(mem) [list $a $b]
        }
        set ::U(mem_t) [clock seconds]
    }
    foreach {P(mem_total) P(mem_used)} $::U(mem) break
    set P(temp) ""
    regexp {Temperature Value: ([0-9]+)} [unifi_cli "show env temperature status"] -> P(temp)
    set up [unifi_cli "show version | include uptime"]
    set P(host) switch
    regexp {^\s*(\S+) uptime} $up -> P(host)
    set secs 0
    foreach {re mul} {{([0-9]+) year} 31536000 {([0-9]+) week} 604800 {([0-9]+) day} 86400 {([0-9]+) hour} 3600 {([0-9]+) minute} 60} {
        if {[regexp $re $up -> v]} { set secs [expr {$secs + $v * $mul}] }
    }
    set P(uptime) $secs
}

# ---------------------------------------------------------------- payload
# rates (bits/s) from the previous sample of this port; max over the last 5 min. Updates VOL.
# Counter strings may exceed 32 bits: "$x.0" makes expr use doubles.
proc port_rates {n now} {
    global P VOL
    set rxr 0; set txr 0
    if {[info exists VOL(r$n)]} { foreach {rxr txr} $VOL(r$n) break }
    set nowms [clock clicks -milliseconds]
    set keep 0
    if {[info exists VOL(p$n)]} {
        foreach {t0 i0 o0} $VOL(p$n) break
        set dt [expr {($nowms - $t0) / 1000.0}]
        set di [expr {"$P($n,ioct).0" - "$i0.0"}]; set do [expr {"$P($n,ooct).0" - "$o0.0"}]
        if {$dt > 0 && $di >= 0 && $do >= 0} {
            set rxr [format %.0f [expr {$di * 8.0 / $dt}]]
            set txr [format %.0f [expr {$do * 8.0 / $dt}]]
        }
        # rebuilt right after the last sample (after a setparam): keep the previous sample and rates
        set keep [expr {$dt < 0.5}]
    }
    if {!$keep} {
        set VOL(p$n) [list $nowms $P($n,ioct) $P($n,ooct)]
        set VOL(r$n) [list $rxr $txr]
    }
    # max over the last 5 min. Samples that a newer one matches or beats in both directions can never be the
    # max again, so they are dropped (the live view adds a sample every 3 s).
    set hist {}; set rxm $rxr; set txm $txr
    if {[info exists VOL(h$n)]} {
        foreach {t a b} $VOL(h$n) {
            if {$now - $t >= 300 || ($a <= $rxr && $b <= $txr && $t <= $now)} continue
            lappend hist $t $a $b
            if {$a > $rxm} { set rxm $a }
            if {$b > $txm} { set txm $b }
        }
    }
    lappend hist $now $rxr $txr
    set VOL(h$n) $hist
    return [list $rxr $txr $rxm $txm]
}

# Reports are built as a list {fragment value fragment value ...}: fragments are text that repeats (between
# ports or reports), values are what changes. [join] gives the JSON, zpack compresses the same list without
# searching the text again.
# port_add appends one port_table entry (full detail) to the caller's list z. The caller's f holds the text
# that is still to be put in front of the entry; on return it holds the text that closes it.
proc port_add {n now uplink_mac} {
    global P ST VOL U JD SEEN
    upvar 1 z z f f
    set up $P($n,up)
    set sn ""
    if {[set named [info exists ST(name.$n)]]} { set sn $ST(name.$n) }
    set poe [expr {$n <= 48 && [info exists P($n,poe_admin)]}]
    # down ports: the entry only depends on a few inputs -> reuse the last one while they are unchanged
    set ck ""
    if {!$up && $n != $U(uplink) && ![info exists P($n,macs)]} {
        set ck [list $P($n,desc) $P($n,admin) $P($n,ioct) $P($n,ooct) $named $sn]
        if {$poe} { lappend ck $P($n,poe_admin) $P($n,poe_on) $P($n,poe_w) $P($n,poe_class) }
        if {[info exists JD($n)]} {
            foreach {k p c} $JD($n) break
            if {[string equal $k $ck]} {
                catch {unset VOL(p$n)}
                eval lappend z [list "$f\{\"port_idx\":"] $p
                set f $c
                return
            }
        }
        catch {unset U(dkey)}
    }
    foreach {rxr txr rxm txm} [port_rates $n $now] break
    lappend z "$f\{\"port_idx\":"
    set first [llength $z]
    # name: UniFi name wins unless it is the default "Port N"
    set name "Port $n"
    if {$P($n,desc) != ""} { set name $P($n,desc) }
    if {$sn != "" && $sn != "Port $n"} { set name $sn }
    if {[string equal $name "Port $n"]} {
        lappend z $n {,"name":"Port } $n
    } else {
        lappend z $n {,"name":"} [string range [jstr $name] 1 end-1]
    }
    if {$n <= 48} { set media GE; set caps 1048623 } else { set media SFP+; set caps 1048608 }
    set en ",\"enable\":[jbool $P($n,admin)]"
    set a "\",\"media\":\"$media\",\"up\":[jbool $up]$en,\"speed_caps\":$caps,\"rx_bytes\":"
    if {$up || $n == $U(uplink)} {
        append en ",\"is_uplink\":[jbool [expr {$n == $U(uplink)}]],\"speed\":$P($n,speed),\"full_duplex\":[jbool $P($n,full)],\"autoneg\":true,\"jumbo\":false,\"flowctrl_rx\":false,\"flowctrl_tx\":false,\"stp_state\":\"forwarding\",\"stp_pathcost\":20000"
        lappend z $a $P($n,ioct) {,"tx_bytes":} $P($n,ooct) "[string range $en [string first {,"is_uplink"} $en] end],\"rx_packets\":" \
            [format %.0f [expr {"$P($n,iu).0" + "$P($n,im).0" + "$P($n,ib).0"}]] {,"tx_packets":} \
            [format %.0f [expr {"$P($n,ou).0" + "$P($n,om).0" + "$P($n,ob).0"}]] \
            {,"rx_multicast":} $P($n,im) {,"rx_broadcast":} $P($n,ib) {,"tx_multicast":} $P($n,om) {,"tx_broadcast":} $P($n,ob)
        if {[string equal "$P($n,rerr) $P($n,terr) $P($n,tdisc)" "0 0 0"]} {
            lappend z {,"rx_errors":0,"tx_errors":0,"rx_dropped":0,"tx_dropped":0,"rx_rate":} $rxr
        } else {
            lappend z {,"rx_errors":} $P($n,rerr) {,"tx_errors":} $P($n,terr) {,"rx_dropped":0,"tx_dropped":} $P($n,tdisc) {,"rx_rate":} $rxr
        }
        lappend z {,"tx_rate":} $txr {,"rx_rate-max":} $rxm {,"tx_rate-max":} $txm
        set c ""
    } else {
        # down ports: send the zeros explicitly - UniFi keeps the last value of any field left out
        set c {,"stp_state":"disabled","speed":0,"full_duplex":false,"rx_rate":0,"tx_rate":0}
        if {[string equal "$P($n,ioct) $P($n,ooct)" "0 0"]} {
            set c "${a}0,\"tx_bytes\":0$c"
        } else {
            lappend z $a $P($n,ioct) {,"tx_bytes":} $P($n,ooct)
        }
    }
    # q, c: the rest of the entry (PoE, device list) as pairs and the text that closes it
    set q {}
    if {$poe} {
        if {$P($n,poe_admin)} { set e {true,"poe_mode":"auto"} } else { set e {false,"poe_mode":"off"} }
        append c ",\"port_poe\":true,\"poe_caps\":7,\"poe_enable\":$e,\"poe_good\":"
        if {$P($n,poe_on)} {
            set cls Unknown
            if {$P($n,poe_class) != ""} { set cls "Class $P($n,poe_class)" }
            set w $P($n,poe_w); set v $U(volts)
            lappend q "${c}true,\"poe_class\":\"$cls\",\"poe_power\":\"" [format %.2f $w] \
                "\",\"poe_voltage\":\"[format %.2f $v]\",\"poe_current\":\"" [format %.2f [expr {$v > 0 ? $w / $v * 1000 : 0}]]
            set c "\""
        } else {
            append c {false,"poe_class":"Unknown","poe_power":"0.00","poe_voltage":"0.00","poe_current":"0.00"}
        }
    } elseif {$n > 48} {
        append c ",\"port_poe\":false,\"sfp_found\":[jbool $up]"
    }
    # mac_table: uplink lists only the upstream gateway (like a real UniFi switch)
    append c {,"mac_table":[}
    if {$n == $U(uplink)} {
        if {$uplink_mac != ""} { append c "\{\"mac\":\"$uplink_mac\",\"static\":false,\"vlan\":1\}" }
    } elseif {[info exists P($n,macs)]} {
        set l {}
        foreach x $P($n,macs) {
            foreach {m vl} $x break
            # uptime = seconds since this MAC was first learned on this port (kept in RAM)
            set mk "m,$m,$n"
            if {![info exists VOL($mk)]} { set VOL($mk) $now }
            set SEEN($mk) 1
            lappend l $m "\",\"static\":false,\"vlan\":$vl,\"age\":0,\"uptime\":" [expr {$now - $VOL($mk)}]
        }
        foreach {m t u} $l break
        lappend q "$c\{\"mac\":\"" $m $t $u
        if {[llength $l] > 3} { lappend q [zmacs $n $l] "" }
        set c "\}"
    }
    append c \]\}
    if {$up} {
        # UniFi replaces a port's whole entry with whatever the newest report says about it: a live-view report
        # that leaves out PoE, STP or the device list blanks them. Keep those parts of this entry for stats_json,
        # as text (px) and as the same text in pairs (pp: text, first fragment, other pairs, closing text).
        set nf [lindex $z [expr {$first + 1}]]
        set p [list [lindex $z [expr {$first + 2}]]]
        set e "\"$en$c"
        if {[llength $q]} {
            lappend p "\"$en[lindex $q 0]"
            foreach x [lrange $q 1 end] { lappend p $x }
            set e $c
        }
        set U(px,$n) "$nf[join $p ""]$e"
        set U(pp,$n) [list $U(px,$n) $nf $p $e]
    }
    if {[llength $q]} { eval lappend z $q }
    set f "$c,"
    if {$ck != ""} { set JD($n) [list $ck [lrange $z $first end] $f] }
}

# Identity fields that open every report, as {text cfgversion text}; rebuilt only when one of them changed.
# cfgversion is a value of its own: it changes with every setting, and the rest keeps its compression plan.
proc ident {} {
    global ST U
    set key [list $U(mac) $U(model) [fwver] $U(ip) $ST(inform_url) $ST(cfgversion) $ST(adopted) $ST(locating)]
    if {[info exists U(ikey)] && [string equal $key $U(ikey)]} { return $U(ident) }
    regsub {^http://} $ST(inform_url) "" u
    set iip [lindex [split [lindex [split $u /] 0] :] 0]
    # inform_url/inform_ip are mandatory: without them the controller answers HTTP 400 ("invalid inform_ip")
    set j "\"mac\":\"$U(mac)\",\"serial\":\"[string toupper [string map {: ""} $U(mac)]]\",\"model\":\"$U(model)\",\"version\":\"[fwver]\",\"ip\":\"$U(ip)\",\"inform_url\":[jstr $ST(inform_url)],\"inform_ip\":\"$iip\",\"cfgversion\":"
    set U(ident) [list $j [jstr $ST(cfgversion)] ",\"default\":[jbool [expr {!$ST(adopted)}]],\"state\":[expr {$ST(adopted) ? 2 : 0}],\"locating\":[jbool $ST(locating)]"]
    set U(ikey) $key
    return $U(ident)
}
proc mem_pct {} {
    global P
    if {$P(mem_total) > 0} { return [format %.1f [expr {100.0 * $P(mem_used) / $P(mem_total)}]] }
    return 0.0
}

proc build_json {} {
    global P ST VOL U SEEN
    set now [clock seconds]
    set uplink_mac ""
    foreach e $P(lldp) { if {[lindex $e 0] == $U(uplink)} { set uplink_mac [lindex $e 1] } }
    # down ports first: that block rarely changes. All its inputs go into one key; while that is unchanged
    # the block is reused as it is, and so is its compressed form (see tnbu_data).
    set key [list [array get ST name.*]]
    set ups {}; set odd 0
    foreach n $P(ports) {
        if {$P($n,up)} { lappend ups $n; continue }
        if {[info exists P($n,macs)] || $n == $U(uplink)} { set odd 1 }
        if {$n <= 48 && [info exists P($n,poe_admin)]} {
            lappend key $n $P($n,desc) $P($n,admin) $P($n,ioct) $P($n,ooct) $P($n,poe_admin) $P($n,poe_on) $P($n,poe_w) $P($n,poe_class)
        } else {
            lappend key $n $P($n,desc) $P($n,admin) $P($n,ioct) $P($n,ooct)
        }
    }
    if {!$odd && [info exists U(dkey)] && [string equal $key $U(dkey)]} {
        # a down port has no previous sample to compute rates from
        foreach k [array names VOL p*] {
            set n [string range $k 1 end]
            if {[info exists P($n,up)] && !$P($n,up)} { unset VOL($k) }
        }
    } else {
        set z {}; set f "\{\"port_table\":\["
        foreach n $P(ports) { if {!$P($n,up)} { port_add $n $now $uplink_mac } }
        set U(dparts) $z
        set U(djson) [join $z ""]
        set U(dend) $f
        if {$odd} { catch {unset U(dkey)} } else { set U(dkey) $key }
    }
    set z {}; set f $U(dend)
    foreach n $ups { port_add $n $now $uplink_mac }
    # forget devices that are no longer learned (a returning device starts a new session)
    set known [array names VOL m,*]
    if {[llength $known] != [array size SEEN]} {
        foreach mk $known { if {![info exists SEEN($mk)]} { unset VOL($mk) } }
    }
    catch {unset SEEN}
    # the constant part of the rest and the LLDP table: rebuilt only when an input changed
    set has_t [expr {$P(temp) != ""}]
    set key [list $U(mac) $U(ip) $U(bootrom) $P(host) $U(netmask) $has_t $P(poe_total) $U(base_mac) $ST(anon_id)]
    if {![info exists U(ckey)] || ![string equal $key $U(ckey)]} {
        set mac $U(mac)
        set U(boot) ",\"bootrom_version\":\"$U(bootrom)\",\"hostname\":[jstr $P(host)],"
        set j ",\"model_display\":\"USW-Pro-48-PoE\",\"board_rev\":7,\"manufacturer_id\":86,\"required_version\":\"4.0.0\""
        append j ",\"selfrun_beacon\":true,\"discovery_response\":false,\"isolated\":false"
        append j ",\"connect_request_ip\":\"$U(ip)\",\"connect_request_port\":\"36800\",\"netmask\":\"$U(netmask)\""
        append j ",\"fw_caps\":1073741824,\"hw_caps\":0,\"sys_error_caps\":0,\"has_speaker\":false,\"ever_crash\":false"
        append j ",\"ever_recovery\":false,\"has_eth1\":false,\"has_fan\":false,\"has_temperature\":[jbool $has_t]"
        append j ",\"reboot_duration\":120,\"update_duration\":600"
        append j ",\"switch_caps\":\{\"max_mirror_sessions\":1,\"max_aggregate_sessions\":0,\"feature_caps\":557100,\"vlan_caps\":6\}"
        append j ",\"total_max_power\":$P(poe_total)"
        append j ",\"if_table\":\[\{\"name\":\"eth0\",\"mac\":\"$mac\",\"ip\":\"$U(ip)\",\"netmask\":\"$U(netmask)\",\"num_port\":52,\"speed\":1000,\"up\":true,\"full_duplex\":true\}\]"
        append j ",\"ethernet_table\":\[\{\"mac\":\"$mac\",\"name\":\"eth0\",\"num_port\":52,\"other_macs\":\[\"$U(base_mac)\"\]\}\]"
        append j ",\"stp_version\":\"rstp\",\"stp_priority\":\"32768\""
        if {$ST(anon_id) != ""} { append j ",\"anon_id\":\"$ST(anon_id)\"" }
        set U(const) $j
        set U(ckey) $key
    }
    if {![info exists U(lkey)] || ![string equal $P(lldp) $U(lkey)]} {
        set l {}
        set c ",\"lldp_table\":\["
        foreach e $P(lldp) {
            foreach {n ch pid pd sd} $e break
            lappend l "$c\{\"chassis_id\":[jstr $ch],\"port_id\":[jstr $pid],\"port_descr\":[jstr $pd],\"chassis_descr\":[jstr $sd],\"local_port_idx\":" $n
            set c ",\"local_port_name\":\"Port $n\",\"is_wired\":true\},"
        }
        set U(lldp) $l
        set U(lend) "[string trimright $c ,]\]"
        set U(lkey) $P(lldp)
    }
    foreach {a id b} [ident] break
    lappend z "[string trimright $f ,]\]" "" "$U(boot)$a" $id $b "" $U(const) ""
    foreach {a b} $U(lldp) { lappend z $a $b }
    set U(zsame) ",\"uptime\":\"$P(uptime)\""
    lappend z "$U(lend),\"time\":" "$now$U(zsame),\"system-stats\":\{\"cpu\":\"$P(cpu).0\",\"mem\":\"[mem_pct]\"" \
        $U(zsame) "\}" ",\"sys_stats\":\{\"loadavg_1\":\"" [format %.2f [expr {$P(cpu) / 100.0}]] \
        {","loadavg_5":"0","loadavg_15":"0","mem_total":} "$P(mem_total),\"mem_used\":$P(mem_used)"
    if {$has_t} {
        lappend z ",\"mem_buffer\":0\},\"general_temperature\":" "$P(temp),\"overheating\":[jbool [expr {$P(temp) >= 70}]]\}"
    } else {
        lappend z ",\"mem_buffer\":0\}\}" ""
    }
    set U(zparts) $z
    set U(zkind) 1
    return [set U(zjson) "$U(djson)[join $z ""]"]
}

# ---------------------------------------------------------------- fast stats report
# Small inform between full reports: identity + system stats + live counters/rates of the ports that are up.
# The controller merges informs into its device state (fields/ports left out keep their values), so this
# keeps the live traffic view current every few seconds at ~1/8 of the cost of a full report.
# IOS E12 Tcl_ScanObjCmd (0x02c72dac): keep counts as strings, not 32-bit ints.
proc collect_counters {} {
    global P
    set out [unifi_cli "show interfaces counters"]
    set ups {}
    foreach n $P(ports) { if {$P($n,up)} { lappend ups $n } }
    set lines {}
    if {[llength $ups] <= 8} {
        foreach {n a ea b eb ia ib ic id oa ob oc od} [counter_seek $out $ups] {
            set P($n,ioct) $ia; set P($n,iu) $ib; set P($n,im) $ic; set P($n,ib) $id
            set P($n,ooct) $oa; set P($n,ou) $ob; set P($n,om) $oc; set P($n,ob) $od
        }
    } else { set lines [split $out \n] }
    set dir 0
    foreach line $lines {
        if {[string first Port $line] == 0} {
            set dir 0
            if {[string first InOctets $line]>=0} {set dir 1}
            if {[string first OutOctets $line]>=0} {set dir 2}
            continue
        }
        if {!$dir || [scan $line {Gi1/0/%d} n]!=1 || ![info exists P($n,up)] || !$P($n,up)} continue
        if {[scan $line {%s %s %s %s %s %s} port a b c d extra]!=5 || ![string equal $port Gi1/0/$n]} continue
        if {![regexp {^[0-9]+ [0-9]+ [0-9]+ [0-9]+$} "$a $b $c $d"]} continue
        if {$dir==1} {
            set rx($n) [list $a $b $c $d]
        } elseif {[info exists rx($n)]} {
            foreach {ia ib ic id} $rx($n) break
            set P($n,ioct) $ia; set P($n,iu) $ib; set P($n,im) $ic; set P($n,ib) $id
            set P($n,ooct) $a; set P($n,ou) $b; set P($n,om) $c; set P($n,ob) $d
            unset rx($n)
        }
    }
    regexp {five seconds: ([0-9]+)%} [unifi_cli "show processes cpu | include CPU"] -> P(cpu)
}
# Ports in chg are sent with full detail in front of the live counters of the other ports (see unifi_build_delta).
proc stats_json {{chg {}} {uplink_mac ""}} {
    global P U
    set now [clock seconds]
    set U(zsame) ",\"uptime\":\"[expr {$P(uptime) + $now - $U(built)}]\""
    foreach {a id b} [ident] break
    set z [list "\{$a" $id "$b,\"time\":" "$now$U(zsame),\"system-stats\":\{\"cpu\":\"$P(cpu).0\",\"mem\":\"[mem_pct]\"" $U(zsame) "\}"]
    set f ",\"port_table\":\["
    foreach n $chg { port_add $n $now $uplink_mac }
    set ups {}
    foreach n $P(ports) { if {$P($n,up)} { lappend ups $n } }
    foreach n $ups {
        if {[llength $chg] && [lsearch -exact $chg $n] >= 0} continue
        foreach {rxr txr rxm txm} [port_rates $n $now] break
        if {$n <= 48} { set media GE; set caps 1048623 } else { set media SFP+; set caps 1048608 }
        lappend z "$f\{\"port_idx\":" $n ",\"media\":\"$media\",\"speed_caps\":$caps,\"up\":true,\"rx_bytes\":" $P($n,ioct) \
            {,"tx_bytes":} $P($n,ooct) \
            {,"rx_packets":} [format %.0f [expr {"$P($n,iu).0" + "$P($n,im).0" + "$P($n,ib).0"}]] \
            {,"tx_packets":} [format %.0f [expr {"$P($n,ou).0" + "$P($n,om).0" + "$P($n,ob).0"}]] \
            {,"rx_rate":} $rxr {,"tx_rate":} $txr {,"rx_rate-max":} $rxm {,"tx_rate-max":} $txm \
            {,"rx_multicast":} $P($n,im) {,"rx_broadcast":} $P($n,ib) {,"tx_multicast":} $P($n,om) {,"tx_broadcast":} $P($n,ob)
        if {[string equal "$P($n,rerr) $P($n,terr) $P($n,tdisc)" "0 0 0"]} {
            set f {,"rx_errors":0,"tx_errors":0,"rx_dropped":0,"tx_dropped":0}
        } else {
            lappend z {,"rx_errors":} $P($n,rerr) {,"tx_errors":} $P($n,terr) {,"rx_dropped":0,"tx_dropped":} $P($n,tdisc)
            set f ""
        }
        # the slow-changing fields exactly as in the last full or delta report
        if {[info exists U(px,$n)]} {
            foreach {t nf p e} $U(pp,$n) break
            if {[string equal $t $U(px,$n)]} {
                eval lappend z [list $f$nf] $p
                set f "$e,"
            } else {
                lappend z "$f,\"name\":" [string range $U(px,$n) 8 end]
                set f ,
            }
        } else { append f ",\"speed\":$P($n,speed)\}," }
    }
    lappend z "[string trimright $f ,]\]\}" ""
    set U(zparts) $z
    set U(zkind) [expr {[llength $chg] ? 2 : 0}]
    return [set U(zjson) [join $z ""]]
}
# per-port state used to spot what changed (link, speed, PoE, learned devices)
proc port_sig {n} {
    global P
    set s "$P($n,up) $P($n,speed) $P($n,admin)"
    if {[info exists P($n,poe_on)]} { append s " $P($n,poe_on) $P($n,poe_admin) $P($n,poe_class)" }
    if {[info exists P($n,macs)]} { append s " $P($n,macs)" }
    return $s
}
# fast report for a link/PoE/device change: re-read the switch, send only the ports that changed
# (the controller merges it; the next full report follows within the minute). Returns the changed ports.
proc unifi_build_delta {} {
    global P ST VOL
    set old {}
    foreach n $P(ports) { lappend old $n [port_sig $n] }
    catch {unset VOL}
    array set VOL [unifi_vol_load]
    collect
    set chg {}
    foreach {n s} $old { if {[info exists P($n,up)] && [port_sig $n] != $s} { lappend chg $n } }
    set uplink_mac ""
    foreach e $P(lldp) { if {[lindex $e 0] == $::U(uplink)} { set uplink_mac [lindex $e 1] } }
    set j [stats_json $chg $uplink_mac]
    catch {unset ::SEEN}
    set ::U(body) [tnbu_encode $j $ST(authkey)]
    unifi_vol_save [array get VOL]
    return $chg
}

proc unifi_build_stats {} {
    global ST VOL
    catch {unset VOL}
    array set VOL [unifi_vol_load]
    collect_counters
    set ::U(json_stats) [stats_json]
    set ::U(body) [tnbu_encode $::U(json_stats) $ST(authkey)]
    unifi_vol_save [array get VOL]
}

# ---------------------------------------------------------------- snappy (raw block format), token-level LZ
proc _varint {n} {
    set out ""
    while {$n >= 128} { append out [binary format c [expr {($n & 127) | 128}]]; set n [expr {$n >> 7}] }
    append out [binary format c $n]
    return $out
}
proc _lit {s a b} {
    # literal s[a..b-1]
    set len [expr {$b - $a}]
    if {$len <= 0} { return "" }
    set out ""
    while {$len > 0} {
        set chunk [expr {$len > 65536 ? 65536 : $len}]
        set l1 [expr {$chunk - 1}]
        if {$l1 < 60} {
            append out [binary format c [expr {$l1 << 2}]]
        } elseif {$l1 < 256} {
            append out [binary format cc [expr {60 << 2}] $l1]
        } else {
            append out [binary format ccc [expr {61 << 2}] [expr {$l1 & 255}] [expr {$l1 >> 8}]]
        }
        append out [string range $s $a [expr {$a + $chunk - 1}]]
        incr a $chunk
        incr len -$chunk
    }
    return $out
}
proc snappy {s} {
    set n [string length $s]
    set out [_varint $n]
    set lit 0
    foreach p [regexp -all -indices -inline {[,\{]} $s] {
        set i [expr {[lindex $p 0] + 1}]
        if {$i < $lit} continue
        if {$i + 8 > $n} break
        set key [string range $s $i [expr {$i + 7}]]
        if {[info exists H($key)]} {
            set j $H($key)
            set off [expr {$i - $j}]
            if {$off < 65536} {
                set L 8
                foreach step {256 64 16 4 1} {
                    while {$i + $L + $step <= $n && [string equal [string range $s [expr {$j + $L}] [expr {$j + $L + $step - 1}]] \
                                                                   [string range $s [expr {$i + $L}] [expr {$i + $L + $step - 1}]]]} {
                        incr L $step
                    }
                }
                append out [_lit $s $lit $i]
                set rem $L
                while {$rem > 0} {
                    set c [expr {$rem > 64 ? ($rem - 64 < 4 ? 60 : 64) : $rem}]
                    append out [binary format ccc [expr {(($c - 1) << 2) | 2}] [expr {$off & 255}] [expr {$off >> 8}]]
                    incr rem -$c
                }
                set lit [expr {$i + $L}]
            }
        }
        set H($key) $i
    }
    append out [_lit $s $lit $n]
    return $out
}

# ---------------------------------------------------------------- transport
proc _rand16 {} {
    set out ""
    for {set i 0} {$i < 4} {incr i} {
        append out [binary format I [expr {int(rand() * 65536) * 65536 + int(rand() * 65536) ^ [clock clicks]}]]
    }
    return $out
}
proc macbytes {m} { return [binary format H12 [string map {: ""} $m]] }

proc inform_post {body} {
    global ST
    regsub {^http://} $ST(inform_url) "" u
    set hp [lindex [split $u /] 0]
    set path /[join [lrange [split $u /] 1 end] /]
    set host [lindex [split $hp :] 0]
    set port [lindex [split $hp :] 1]
    if {$port == ""} { set port 8080 }
    set s [socket $host $port]
    # non-blocking + event servicing: a blocking write of >~3 KB stalls 1-2 s on IOS (and burns CPU)
    fconfigure $s -translation binary -buffering full -buffersize 65536 -blocking 0
    puts -nonewline $s "POST $path HTTP/1.0\r\nHost: $hp\r\nContent-Type: application/x-binary\r\nUser-Agent: AirControl Agent v1.0\r\nAccept: */*\r\nContent-Length: [string length $body]\r\nConnection: close\r\n\r\n$body"
    flush $s
    set r ""
    set dl [expr {[clock seconds] + 15}]
    while {[clock seconds] < $dl} {
        update
        append r [read $s]
        if {[eof $s]} break
        after 10
    }
    close $s
    set code 0
    regexp {^HTTP/[0-9.]+ ([0-9]+)} $r -> code
    set i [string first "\r\n\r\n" $r]
    return [list $code [string range $r [expr {$i + 4}] end]]
}

# ---------------------------------------------------------------- snappy from {fragment value ...} lists
# A fragment that already occurred in this report becomes one back-reference to its last position; the first
# time it is written as planned by zplan (which looks for matches once; the plan is kept in
# ZQ0 for live, ZQ1 for full and ZQ2 for delta reports, whose texts come in a different order). Values are
# always literal. Nothing here depends on the plan being good: every reference is to text known to be equal.
#   W(fragment)  where that text last started in the output (caller's array)
#   ZH(length)   literal header, ZT(length) copy tags (join them with the 2-byte offset)
for {set i 1} {$i <= 60} {incr i} { set ::ZH($i) [binary format c [expr {($i - 1) << 2}]] }
set ::ZH(0) ""
set ::ZT(0) {}
proc ztag {len} {
    set t {}
    while {$len > 0} {
        set c [expr {$len > 64 ? ($len < 68 ? 60 : 64) : $len}]
        lappend t [binary format c [expr {(($c - 1) << 2) | 2}]]
        incr len -$c
    }
    return [lappend t ""]
}
proc zcopy {o len} {
    if {$len < 12 && $len > 3 && $o < 2048} { return [binary format cc [expr {(($len - 4) << 2) | (($o >> 8) << 5) | 1}] $o] }
    return [join [ztag $len] [binary format s $o]]
}
proc zpack {z pos} {
    upvar 1 W W
    global ZH ZT U
    upvar #0 ZQ$U(zkind) ZQ
    set out ""; set lit ""; set k 0
    foreach {f v} $z {
        set n [string length $f]
        if {[info exists W($f)]} {
            set o [expr {$pos - $W($f)}]
            if {$n < 12 && $o < 2048 && $n > 3} {
                set c [binary format cc [expr {(($n - 4) << 2) | (($o >> 8) << 5) | 1}] $o]
            } else { set c [join $ZT($n) [binary format s $o]] }
            if {$k > 60} { append out [_lit $lit 0 $k] $c } else { append out $ZH($k) $lit $c }
            set W($f) $pos
            set lit $v
            set k [string length $v]
            incr pos $n
            incr pos $k
            continue
        }
        set W($f) $pos
        set try 0
        # fails when there is no plan yet, or it refers to a fragment that is not in this report
        while {[catch {
            foreach {a els b} $ZQ($f) break
            set c ""
            foreach {g d m s} $els {
                set o [expr {$pos - $W($g) + $d}]
                if {$m < 12 && $o < 2048 && $m > 3} {
                    append c [binary format cc [expr {(($m - 4) << 2) | (($o >> 8) << 5) | 1}] $o] $s
                } else { append c [join $ZT($m) [binary format s $o]] $s }
            }
        } err]} {
            if {[incr try] > 2} { error "zpack: $err" }
            zplan $f $pos
        }
        append lit $a
        if {[llength $els]} {
            set k [string length $lit]
            if {$k > 60} { append out [_lit $lit 0 $k] $c } else { append out $ZH($k) $lit $c }
            set lit $b
        }
        append lit $v
        set k [string length $lit]
        incr pos $n
        incr pos [string length $v]
    }
    if {$k > 60} { return [append out [_lit $lit 0 $k]] }
    return [append out $ZH($k) $lit]
}
# Longest text at f[i] that also occurs earlier in the search text of zplan (which ends with f, f[0] is at b).
# Returns {length position}; the search always finds at least f itself.
proc zfind {i} {
    upvar 1 f f txt txt b b n n
    set at [expr {$b + $i}]
    set j [string first [string range $f $i [expr {$i + 3}]] $txt]
    if {$j >= $at || $i + 4 > $n} { return {0 0} }
    set len 4; set hi [expr {$n - $i + 1}]; set m 8
    while {$hi - $len > 1} {
        if {$m >= $hi} { set m [expr {($len + $hi) / 2}] }
        set q [string first [string range $f $i [expr {$i + $m - 1}]] $txt $j]
        if {$q < $at} { set len $m; set j $q; incr m $m } else { set hi $m }
    }
    return [list $len $j]
}
# Plans how to write fragment f the first time: ZQ(f) = {literal {g d len bytes ...} literal}. Each group is a
# copy of len characters from fragment g (offset = position of f - position of g + d) and the ready-made
# snappy bytes that follow it.
proc zplan {f pos} {
    upvar 1 W W
    global ZT U
    upvar #0 ZQ$U(zkind) ZQ
    set n [string length $f]
    if {![info exists ZT($n)]} { set ZT($n) [ztag $n] }
    if {[array size ZQ] > 200} { unset ZQ }
    set ZQ($f) [list $f {} ""]
    # one string with everything written so far in this report; \n never occurs in a fragment. Text that is new
    # in every report (uptime, device lists) would only make the plan short-lived.
    if {[string first \n $f] >= 0} return
    set txt "\n"
    foreach g [array names W] {
        if {![string equal $g $f] && ![string match {,"uptime":"*} $g] && ![string match "\},\{\"mac\":*" $g]} { append txt $g \n }
    }
    set b [string length $txt]
    append txt $f
    set els {}; set s ""; set first ""
    set i 0; set from 0; set next ""
    while {$i + 4 <= $n} {
        if {$next == ""} {
            if {[string first [string range $f $i [expr {$i + 3}]] $txt] >= $b + $i} { incr i; continue }
            set next [zfind $i]
        }
        foreach {len j} $next break
        set next ""
        if {!$len} { incr i; continue }
        if {$len < 32} {
            # one character later may give a longer match
            set next [zfind [expr {$i + 1}]]
            if {[lindex $next 0] > $len + 1} { incr i; continue }
            set next ""
        }
        if {$j < $b} {
            # inside another fragment: the offset is only known when the report is written
            set p [expr {[string last \n $txt $j] + 1}]
            set g [string range $txt $p [expr {[string first \n $txt $j] - 1}]]
            set d [expr {$i - ($j - $p)}]
            set o [expr {$pos - $W($g) + $d}]
        } else { set g $f; set d [expr {$b + $i - $j}]; set o $d }
        if {$len < 6 && ($o >= 2048 || $len < 4)} { incr i; continue }
        if {![llength $els]} {
            set first [string range $f 0 [expr {$i - 1}]]
            set els [list $g $d $len]
        } elseif {$j < $b} {
            lappend els "$s[_lit $f $from $i]" $g $d $len
            set s ""
        } else {
            append s [_lit $f $from $i] [zcopy $d $len]
        }
        if {![info exists ZT($len)]} { set ZT($len) [ztag $len] }
        incr i $len
        set from $i
    }
    if {[llength $els]} { set ZQ($f) [list $first [lappend els $s] [string range $f $from end]] }
}
# mac_table entries after the first one, r = {mac tail uptime ...} of all entries. They only refer back to each
# other and to the end of the first entry, always at the same distance, so they are packed once per list and
# stored as the plan of one fragment (the live view repeats it every few seconds). Returns the text.
proc zmacs {port r} {
    global U ZQ0 ZQ1 ZQ2
    set g "\},\{\"mac\":\""
    foreach {m t u} $r break
    set tp $t; set vl [string length $t]
    set wt 0; set X($t$u) 0
    set pos [string length $t$u]
    set txt ""; set out ""; set lit ""; set len 0
    foreach {m t u} [lrange $r 3 end] {
        # separator: part of the copy before it when there is one
        if {$len} {
            append out [zcopy $o [expr {$len + 10}]]
        } elseif {[string equal $txt ""]} { set lit $g } else {
            append out [_lit $lit 0 [string length $lit]] [zcopy [expr {$pos - $wg}] 10]
            set lit ""
        }
        set wg $pos; incr pos 10
        # address: the vendor half is often shared
        set v [string range $m 0 8]
        if {[info exists V($v)]} {
            append out [_lit $lit 0 [string length $lit]] [zcopy [expr {$pos - $V($v)}] 9]
            set lit [string range $m 9 end]
        } else { append lit $m }
        set V($v) $pos
        incr pos [string length $m]
        append out [_lit $lit 0 [string length $lit]]
        # tail: same VLAN and uptime as an earlier entry, or the same text around other numbers
        set n [string length $t]; set len 0; set lit $u
        if {[info exists X($t$u)]} {
            set o [expr {$pos - $X($t$u)}]; set len [string length $t$u]; set lit ""
        } elseif {[string equal $t $tp]} {
            append out [zcopy [expr {$pos - $wt}] $n]
        } else {
            # 24 characters before the VLAN number, 18 after it
            append out [zcopy [expr {$pos - $wt}] 24] [_lit $t 24 [expr {$n - 18}]] [zcopy [expr {$pos + $n - $wt - $vl}] 18]
        }
        set X($t$u) $pos; set wt $pos; set vl $n; set tp $t
        incr pos [string length $t$u]
        append txt $g $m $t $u
    }
    if {$len} { append out [zcopy $o $len] } else { append out [_lit $lit 0 [string length $lit]] }
    foreach q {ZQ0 ZQ1 ZQ2} {
        if {[info exists U(mr,$port)]} { catch {unset ${q}($U(mr,$port))} }
        set ${q}($txt) [list "" [list $txt 0 0 $out] ""]
    }
    set U(mr,$port) $txt
    return $txt
}
# compressed form of a report. The report last built is packed from its fragment list; the down-port block in
# front is packed once and reused while its text is the same. Any other text goes through [snappy].
proc tnbu_data {json} {
    global U
    if {![info exists U(zjson)] || ![string equal $json $U(zjson)] || [string length $json] > 65000} { return [snappy $json] }
    if {[catch {zreport $json} data]} {
        incr U(zfail)
        unifi_log "compress error: $data"
        foreach k {zsrc zjson} { catch {unset U($k)} }
        return [snappy $json]
    }
    return $data
}
proc zreport {json} {
    global U
    set data [_varint [string length $json]]
    set pos 0
    if {$U(zkind) == 1} {
        if {![info exists U(zsrc)] || ![string equal $U(djson) $U(zsrc)]} {
            set U(zpre) [zpack $U(dparts) 0]
            set U(zw) [array get W]
            set U(zsrc) $U(djson)
            incr U(zs_miss)
        } else {
            array set W $U(zw)
            incr U(zs_hit)
        }
        append data $U(zpre)
        set pos [string length $U(djson)]
    }
    # the uptime is in the report twice: the second one refers to the first
    set W($U(zsame)) [string first $U(zsame) $json $pos]
    return [append data [zpack $U(zparts) $pos]]
}
proc tnbu_encode {json key} {
    set data [tnbu_data $json]
    set iv [ks_iv $key]
    # flags: 0x01 encrypted | 0x04 snappy | 0x08 AES-GCM
    set hdr "TNBU[binary format I 1][macbytes $::U(mac)][binary format S 13]$iv[binary format II 1 [expr {[string length $data] + 16}]]"
    return "$hdr[gcm_seal $key $hdr $data]"
}
proc tnbu_decode {raw key} {
    if {[string range $raw 0 3] != "TNBU"} { error "bad reply magic" }
    binary scan [string range $raw 14 15] S flags
    set iv [string range $raw 16 31]
    binary scan [string range $raw 36 39] I len
    set payload [string range $raw 40 [expr {40 + $len - 1}]]
    if {$flags & 8} {
        set out [gcm_crypt $key $iv "" [string range $payload 0 end-16] 1]
    } else {
        error "controller replied without AES-GCM (flags $flags)"
    }
    if {$flags & 6} { error "controller replied compressed (flags $flags) - not supported on the switch" }
    return $out
}

# ---------------------------------------------------------------- controller replies
proc jget {json key} {
    # value of a top-level string/number/bool key (good enough for inform replies)
    set re "\"$key\"\\s*:\\s*(\"((\[^\"\\\\\]|\\\\.)*)\"|(\[-0-9.a-z\]+))"
    if {![regexp $re $json -> all sval _ nval]} { return "" }
    if {[string index $all 0] == "\""} {
        return [string map [list \\n \n \\r \r \\t \t \\\" \" \\/ / \\\\ \\] $sval]
    }
    return $nval
}
proc kv_lines {txt} {
    set out {}
    foreach line [split $txt \n] {
        set i [string first = $line]
        if {$i > 0} { lappend out [string trim [string range $line 0 [expr {$i - 1}]]] [string trim [string range $line [expr {$i + 1}] end]] }
    }
    return $out
}

# "write memory" takes seconds; the informer defers it (::U(defer_save)) so UniFi sees the change first
proc save_config {} {
    if {[info exists ::U(defer_save)] && $::U(defer_save)} { set ::U(dirty) [clock seconds]; return }
    unifi_cli "write memory"
}

proc port_mode {n} {
    set out [unifi_cli "show interfaces Gi1/0/$n switchport | include Administrative Mode"]
    if {[string match "*trunk*" $out]} { return trunk }
    return access
}

proc apply_vlans {changes} {
    # changes: list of port vlan
    set vlans {}
    foreach line [split [unifi_cli "show vlan brief"] \n] { if {[regexp {^([0-9]+)\s} $line -> v]} { lappend vlans $v } }
    set cfg {}
    foreach {n v} $changes {
        if {$n == $::U(uplink) || $n < 1 || $n > 52} { unifi_log "VLAN: port $n skipped (protected)"; continue }
        if {[lsearch -exact $vlans $v] < 0} { unifi_log "VLAN: port $n NOT changed - VLAN $v does not exist on the Cisco"; continue }
        if {[port_mode $n] == "trunk"} {
            lappend cfg "interface Gi1/0/$n" "switchport trunk native vlan $v" "exit"
            unifi_log "VLAN: port $n trunk native VLAN -> $v"
        } else {
            lappend cfg "interface Gi1/0/$n" "switchport access vlan $v" "exit"
            unifi_log "VLAN: port $n access VLAN -> $v"
        }
    }
    if {[llength $cfg]} { unifi_config $cfg; save_config; unifi_log "VLAN: applied" }
}

# parse UniFi VLAN membership -> list {port untagged_vid {tagged vids}} for ports 1..52
proc vlan_plan {sc} {
    set ids {}
    foreach line [split $sc \n] {
        if {[regexp {^switch\.vlan\.([0-9]+)\.id=([0-9]+)} $line -> k vid]} { set VID($k) $vid; lappend ids $k }
        if {[regexp {^switch\.vlan\.([0-9]+)\.mode=(\S+)} $line -> k m]} { set VMODE($k) $m }
        if {[regexp {^switch\.vlan\.([0-9]+)\.port\.([0-9]+)\.mode=(\S+)} $line -> k n m]} { set PMODE($k,$n) $m }
    }
    if {![llength $ids]} { return {} }
    set out {}
    for {set n 1} {$n <= 52} {incr n} {
        set u ""
        set t {}
        foreach k $ids {
            set m tagged
            if {[info exists VMODE($k)]} { set m $VMODE($k) }
            if {[info exists PMODE($k,$n)]} { set m $PMODE($k,$n) }
            if {$m == "untagged" && $u == ""} { set u $VID($k) } elseif {$m == "tagged"} { lappend t $VID($k) }
        }
        lappend out $n $u [lsort -integer $t]
    }
    return $out
}

# make the Cisco ports match UniFi: no tagged VLANs -> access port; tagged -> 802.1Q trunk with native = untagged
proc apply_vlan_plan {plan} {
    set have {}
    foreach line [split [unifi_cli "show vlan brief"] \n] { if {[regexp {^([0-9]+)\s} $line -> v]} { lappend have $v } }
    set cfg {}
    set need {}
    foreach {n u t} $plan {
        if {$n == $::U(uplink) || $n < 1 || $n > 52} continue
        foreach v [concat $u $t] { if {$v != "" && [lsearch -exact $need $v] < 0} { lappend need $v } }
        if {![llength $t] && $u != ""} {
            lappend cfg "interface Gi1/0/$n" "switchport mode access" "switchport access vlan $u" \
                "no switchport trunk allowed vlan" "no switchport trunk native vlan" "no spanning-tree portfast edge trunk" "exit"
            unifi_log "VLAN: port $n access VLAN $u"
        } else {
            set allowed [concat $u $t]
            set native $u
            if {$native == ""} { set native 1 }
            if {![llength $allowed]} { set al none } else { set al [join $allowed ,] }
            # edge trunk: devices on it come up at once (portfast edge default only covers access ports)
            lappend cfg "interface Gi1/0/$n" "switchport trunk native vlan $native" "switchport trunk allowed vlan $al" \
                "switchport mode trunk" "spanning-tree portfast edge trunk" "exit"
            unifi_log "VLAN: port $n trunk native $u tagged [join $t ,]"
        }
    }
    # VLANs UniFi uses but the Cisco lacks: create them, and let them over the uplink (add only, never remove)
    set pre {}
    foreach v $need {
        if {$v >= 1002 && $v <= 1005} continue
        if {[lsearch -exact $have $v] < 0} { lappend pre "vlan $v" "exit"; unifi_log "VLAN: created VLAN $v" }
    }
    if {[llength $need]} { lappend pre "interface Gi1/0/$::U(uplink)" "switchport trunk allowed vlan add [join $need ,]" "exit" }
    if {[llength $cfg]} { unifi_config [concat $pre $cfg]; save_config; unifi_log "VLAN: applied" }
}

proc apply_poe {changes} {
    set cfg {}
    foreach {n on} $changes {
        if {$n == $::U(uplink) || $n < 1 || $n > 48} continue
        lappend cfg "interface Gi1/0/$n" [expr {$on ? "power inline auto" : "power inline never"}] "exit"
        unifi_log "PoE: port $n turned [expr {$on ? "on" : "off"}]"
    }
    if {[llength $cfg]} { unifi_config $cfg; save_config }
}

proc apply_enable {changes} {
    set cfg {}
    foreach {n on} $changes {
        if {$n == $::U(uplink) || $n < 1 || $n > 52} { unifi_log "port $n on/off skipped (protected)"; continue }
        lappend cfg "interface Gi1/0/$n" [expr {$on ? "no shutdown" : "shutdown"}] "exit"
        unifi_log "port $n [expr {$on ? "enabled" : "disabled"}]"
    }
    if {[llength $cfg]} { unifi_config $cfg; save_config }
}

proc power_cycle {n} {
    if {![string is integer -strict $n]} { unifi_log "PoE: restart with no port number"; return }
    if {$n == $::U(uplink) || $n < 1 || $n > 48} { unifi_log "PoE: restart port $n skipped (not allowed)"; return }
    if {[string match "*never*" [unifi_cli "show running-config interface Gi1/0/$n | include power inline"]]} {
        unifi_log "PoE: port $n has PoE off, nothing to restart"; return
    }
    unifi_config [list "interface Gi1/0/$n" "power inline never" "exit"]
    after 5000
    unifi_config [list "interface Gi1/0/$n" "power inline auto" "exit"]
    unifi_log "PoE: port $n restarted (off 5 s, back on)"
}

proc handle_reply {json} {
    global ST
    set type [jget $json _type]
    set ::U(last_type) $type
    # live view: the controller sets live_update/include_blocks while someone watches the device
    set lu [jget $json live_update]
    set ib ""
    regexp {"include_blocks"\s*:\s*\[([^\]]*)\]} $json -> ib
    if {$type == "noop" && "$lu|$ib" != $::U(live)} {
        set ::U(live) "$lu|$ib"
        unifi_log "live view: live_update=$lu include_blocks=$ib interval=[jget $json interval]"
    }
    set ::U(interval) [jget $json interval]
    if {$type == "noop" || $type == ""} { return 0 }
    if {$type == "setparam"} {
        array set MG [kv_lines [jget $json mgmt_cfg]]
        if {[info exists MG(authkey)] && [regexp {^[0-9a-fA-F]{32}$} $MG(authkey)]} {
            set ST(authkey) [string tolower $MG(authkey)]
            set ST(adopted) 1
        }
        if {[info exists MG(cfgversion)]} { set ST(cfgversion) $MG(cfgversion) }
        if {[info exists MG(inform_url)] && [string match http://* $MG(inform_url)]} { set ST(inform_url) $MG(inform_url) }
        set sc [jget $json system_cfg]
        if {$sc != ""} {
            # keep the last config UniFi sent (secrets stripped) so new settings can be mapped later
            if {![catch {open "$::U(dir)/last_cfg.txt" w} f]} {
                foreach line [split $sc \n] { if {![regexp -nocase {key|pass|secret|psk|token} $line]} { puts $f $line } }
                close $f
            }
            set vch {}; set pch {}
            array set NEW {}
            foreach {k v} [kv_lines $sc] {
                if {[regexp {^switch\.port\.([0-9]+)\.(name|pvid|poe|enable|enabled|opmode)$} $k -> n f]} { set NEW($f.$n) $v }
            }
            for {set n 1} {$n <= 52} {incr n} {
                if {[info exists NEW(name.$n)]} { set ST(name.$n) [string range $NEW(name.$n) 0 63] }
                set pv 1
                if {[info exists NEW(pvid.$n)]} { set pv $NEW(pvid.$n) }
                set old 1
                if {[info exists ST(pvid.$n)]} { set old $ST(pvid.$n) }
                if {$pv != $old} { lappend vch $n $pv }
                set ST(pvid.$n) $pv
                if {[info exists NEW(poe.$n)]} {
                    set on [expr {[lsearch -exact {off shutdown} $NEW(poe.$n)] < 0}]  ;# UniFi sends poe=shutdown for "off"
                    if {[info exists ST(poe.$n)] && $ST(poe.$n) != $on} { lappend pch $n $on }
                    set ST(poe.$n) $on
                }
            }
            # port on/off: UniFi "disable port" -> shutdown on the Cisco (edge-triggered, never the uplink)
            set ech {}
            for {set n 1} {$n <= 52} {incr n} {
                set on 1
                foreach f {enable enabled} { if {[info exists NEW($f.$n)] && [lsearch -exact {false disabled 0} $NEW($f.$n)] >= 0} { set on 0 } }
                if {[info exists NEW(opmode.$n)] && $NEW(opmode.$n) == "disabled"} { set on 0 }
                set old 1
                if {[info exists ST(en.$n)]} { set old $ST(en.$n) }
                if {$on != $old} { lappend ech $n $on }
                set ST(en.$n) $on
            }
            if {[llength $ech]} { apply_enable $ech }
            # full VLAN membership (switch.vlan.K.id/mode + switch.vlan.K.port.N.mode), sent since vlan_caps bit 2
            set vfull [vlan_plan $sc]
            if {[llength $vfull]} {
                set vch {}
                set vplan {}
                foreach {n u t} $vfull {
                    set sig "$u|[join $t ,]"
                    if {[info exists ST(vs.$n)] && $ST(vs.$n) != $sig} { lappend vplan $n $u $t }
                    set ST(vs.$n) $sig
                }
                if {[llength $vplan]} { apply_vlan_plan $vplan }
            }
            if {[llength $vch]} { apply_vlans $vch }
            if {[llength $pch]} { apply_poe $pch }
        }
        st_save
        unifi_log "setparam applied (cfgversion $ST(cfgversion))"
        return 1
    }
    if {$type == "cmd"} {
        set c [jget $json cmd]
        if {$c == "set-locate"} { set ST(locating) 1; st_save }
        if {$c == "unset-locate"} { set ST(locating) 0; st_save }
        if {[lsearch -exact {power-cycle power_cycle poe-power-cycle} $c] >= 0} {
            set n [jget $json port]
            if {$n == ""} { set n [jget $json port_idx] }
            power_cycle $n
        }
        unifi_log "cmd $c"
        return 1
    }
    if {$type == "upgrade"} {
        # "Update" clicked in UniFi: the Cisco keeps running IOS; report the requested version as installed
        set v [jget $json version]
        if {[regexp {^[0-9][0-9.]+$} $v]} { set ST(fwver) $v; st_save }
        unifi_log "firmware update to $v requested - nothing to flash on the Cisco, now reporting $v"
        return 1
    }
    if {$type == "setdefault"} {
        set anon $ST(anon_id)
        catch {unset ST}
        array set ST [list adopted 0 authkey $::U(default_key) cfgversion ? inform_url $::U(inform_url) anon_id $anon locating 0]
        st_save
        unifi_log "setdefault: back to unadopted"
        return 1
    }
    unifi_log "unhandled reply type $type"
    return 0
}

# ---------------------------------------------------------------- one round
# ---- split API used by loop.tcl: build once, re-post the same sealed body to poll for changes
proc unifi_build {} {
    global ST VOL
    st_load
    catch {unset VOL}
    array set VOL [unifi_vol_load]
    collect
    set ::U(json) [build_json]
    set ::U(body) [tnbu_encode $::U(json) $ST(authkey)]
    unifi_vol_save [array get VOL]
    set ::U(built) [clock seconds]
}
# returns 1 when the controller sent something (config/command) -> caller rebuilds and sends at once
proc unifi_send {} {
    global ST
    foreach {code reply} [inform_post $::U(body)] break
    if {$code == 404 && !$ST(adopted)} { unifi_log "pending adoption (404)"; return 0 }
    if {$code != 200} { unifi_log "inform HTTP $code"; return 0 }
    if {[catch {tnbu_decode $reply $ST(authkey)} txt]} { set txt [tnbu_decode $reply $::U(default_key)] }
    return [handle_reply $txt]
}
# cheap change detector: link status/speed/VLAN + PoE state (two ~5 ms show commands)
proc quick_sig {} {
    set a [unifi_cli "show interfaces status"]
    set b [unifi_cli "show power inline"]
    # Compare the complete fresh PoE read before reusing the normalized text.
    if {![info exists ::U(qraw)] || ![string equal $b $::U(qraw)]} {
        regsub -all {[0-9]+\.[0-9] } $b "" ::U(qnorm)
        set ::U(qraw) $b
    }
    return "$a$::U(qnorm)"
}
# which devices are learned where (client connect / move / leave)
proc mac_sig {} {
    set out ""
    set raw [unifi_cli "show mac address-table dynamic"]
    # Always read IOS; only skip parsing a byte-identical table.
    if {[info exists ::U(mac_raw)] && [string equal $raw $::U(mac_raw)]} {
        return $::U(mac_norm)
    }
    foreach line [split $raw \n] {
        if {[regexp {^\s*([0-9]+)\s+([0-9a-f.]+)\s+\S+\s+(\S+)} $line -> vl m ifn]} { append out "$vl $m $ifn\n" }
    }
    set ::U(mac_norm) $out
    set ::U(mac_raw) $raw
    return $out
}

proc unifi_run {} {
    global ST VOL
    set t0 [clock clicks -milliseconds]
    st_load
    catch {unset VOL}
    array set VOL [unifi_vol_load]
    collect
    set t1 [clock clicks -milliseconds]
    set json [build_json]
    set t2 [clock clicks -milliseconds]
    set again 1
    set rounds 0
    while {$again && $rounds < 3} {
        incr rounds
        set body [tnbu_encode $json $ST(authkey)]
        set t3 [clock clicks -milliseconds]
        foreach {code reply} [inform_post $body] break
        set t4 [clock clicks -milliseconds]
        set again 0
        if {$code == 404 && !$ST(adopted)} {
            unifi_log "pending adoption (404)"
        } elseif {$code != 200} {
            unifi_log "inform HTTP $code"
        } else {
            if {[catch {tnbu_decode $reply $ST(authkey)} txt]} {
                set txt [tnbu_decode $reply $::U(default_key)]
            }
            set again [handle_reply $txt]
            if {$again} { set json [build_json] }
        }
    }
    unifi_vol_save [array get VOL]
    set ::U(timing) "collect [expr {$t1 - $t0}] json [expr {$t2 - $t1}] ([string length $json] B) crypt [expr {$t3 - $t2}] http [expr {$t4 - $t3}] ms, code $code"
    return $::U(timing)
}
