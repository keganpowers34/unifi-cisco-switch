# prints: <report kind> <sealed packet as hex>. Checked by test_reports.py
source [file dirname [info script]]/common.tcl
set status "show interfaces status"
set ST(name.1) {A&B "quoted" back\slash, end}
unifi_build; puts "full [hex $::U(body)]"
unifi_build_stats; puts "live [hex $::U(body)]"
# a device leaves port 1 and port 3 goes down: change report, then the next live report
regsub -line {^ *[0-9]+ +[0-9a-f.]+ +\S+ +Gi1/0/1 *$} $CLI(show\ mac\ address-table\ dynamic) {} CLI(show\ mac\ address-table\ dynamic)
regsub -line {^(Gi1/0/3 .{21})connected   } $CLI($status) {\1notconnect  } CLI($status)
puts "changed [unifi_build_delta]"
puts "delta [hex $::U(body)]"
unifi_build_stats; puts "live2 [hex $::U(body)]"
if {[llength $CONFIG]} { error "a report must never configure the switch: $CONFIG" }
