# AES-128-GCM in plain Tcl for Cisco IOS tclsh (Tcl 8.3.4). Checked by tests/test_crypto.py.
# Works with 32-bit wrapping ints (IOS) and bignums (desktop): words are bit patterns, every byte use is masked.
set ::AES_SBOX {99 124 119 123 242 107 111 197 48 1 103 43 254 215 171 118 202 130 201 125 250 89 71 240 173 212 162 175 156 164 114 192 183 253 147 38 54 63 247 204 52 165 229 241 113 216 49 21 4 199 35 195 24 150 5 154 7 18 128 226 235 39 178 117 9 131 44 26 27 110 90 160 82 59 214 179 41 227 47 132 83 209 0 237 32 252 177 91 106 203 190 57 74 76 88 207 208 239 170 251 67 77 51 133 69 249 2 127 80 60 159 168 81 163 64 143 146 157 56 245 188 182 218 33 16 255 243 210 205 12 19 236 95 151 68 23 196 167 126 61 100 93 25 115 96 129 79 220 34 42 144 136 70 238 184 20 222 94 11 219 224 50 58 10 73 6 36 92 194 211 172 98 145 149 228 121 231 200 55 109 141 213 78 169 108 86 244 234 101 122 174 8 186 120 37 46 28 166 180 198 232 221 116 31 75 189 139 138 112 62 181 102 72 3 246 14 97 53 87 185 134 193 29 158 225 248 152 17 105 217 142 148 155 30 135 233 206 85 40 223 140 161 137 13 191 230 66 104 65 153 45 15 176 84 187 22}

proc aes_init_tables {} {
    global T0 T1 T2 T3 S S8 S16 S24 R8
    set i 0
    foreach s $::AES_SBOX {
        set S($i) $s
        set s2 [expr {(($s << 1) ^ (($s & 0x80) ? 0x11b : 0)) & 0xff}]
        set s3 [expr {$s2 ^ $s}]
        set T0($i) [expr {($s2 << 24) | ($s << 16) | ($s << 8) | $s3}]
        set T1($i) [expr {($s3 << 24) | ($s2 << 16) | ($s << 8) | $s}]
        set T2($i) [expr {($s << 24) | ($s3 << 16) | ($s2 << 8) | $s}]
        set T3($i) [expr {($s << 24) | ($s << 16) | ($s3 << 8) | $s2}]
        set S8($i) [expr {$s << 8}]
        set S16($i) [expr {$s << 16}]
        set S24($i) [expr {$s << 24}]
        incr i
    }
    # R8(b): top word after shifting a 128-bit value whose low byte is b right by 8 bits with GCM reduction
    for {set b0 0} {$b0 < 256} {incr b0} {
        set a 0; set d $b0
        for {set k 0} {$k < 8} {incr k} {
            set lsb [expr {$d & 1}]
            set d [expr {($d >> 1) & 0x7fffffff}]
            set a [expr {(($a >> 1) & 0x7fffffff) ^ ($lsb ? 0xe1000000 : 0)}]
        }
        set R8($b0) $a
    }
}

# key: 32 hex chars -> RK(0..43)
proc aes_set_key {hex} {
    global S S8 S16 RK
    for {set i 0} {$i < 4} {incr i} {
        scan [string range $hex [expr {$i * 8}] [expr {$i * 8 + 7}]] %x w
        set RK($i) $w
    }
    set rcon {1 2 4 8 16 32 64 128 27 54}
    for {set i 4} {$i < 44} {incr i} {
        set t $RK([expr {$i - 1}])
        if {$i % 4 == 0} {
            set r [lindex $rcon [expr {$i / 4 - 1}]]
            set t [expr {(($S([expr {($t >> 16) & 0xff}]) ^ $r) << 24) | $S16([expr {($t >> 8) & 0xff}])
                         | $S8([expr {$t & 0xff}]) | $S([expr {($t >> 24) & 0xff}])}]
        }
        set RK($i) [expr {$RK([expr {$i - 4}]) ^ $t}]
    }
}

proc aes_enc {a b c d} {
    global T0 T1 T2 T3 S S8 S16 S24 RK
    set a [expr {$a ^ $RK(0)}]; set b [expr {$b ^ $RK(1)}]; set c [expr {$c ^ $RK(2)}]; set d [expr {$d ^ $RK(3)}]
    set e [expr {$T0([expr {($a >> 24) & 255}]) ^ $T1([expr {($b >> 16) & 255}]) ^ $T2([expr {($c >> 8) & 255}]) ^ $T3([expr {$d & 255}]) ^ $RK(4)}]
    set f [expr {$T0([expr {($b >> 24) & 255}]) ^ $T1([expr {($c >> 16) & 255}]) ^ $T2([expr {($d >> 8) & 255}]) ^ $T3([expr {$a & 255}]) ^ $RK(5)}]
    set g [expr {$T0([expr {($c >> 24) & 255}]) ^ $T1([expr {($d >> 16) & 255}]) ^ $T2([expr {($a >> 8) & 255}]) ^ $T3([expr {$b & 255}]) ^ $RK(6)}]
    set h [expr {$T0([expr {($d >> 24) & 255}]) ^ $T1([expr {($a >> 16) & 255}]) ^ $T2([expr {($b >> 8) & 255}]) ^ $T3([expr {$c & 255}]) ^ $RK(7)}]
    set a [expr {$T0([expr {($e >> 24) & 255}]) ^ $T1([expr {($f >> 16) & 255}]) ^ $T2([expr {($g >> 8) & 255}]) ^ $T3([expr {$h & 255}]) ^ $RK(8)}]
    set b [expr {$T0([expr {($f >> 24) & 255}]) ^ $T1([expr {($g >> 16) & 255}]) ^ $T2([expr {($h >> 8) & 255}]) ^ $T3([expr {$e & 255}]) ^ $RK(9)}]
    set c [expr {$T0([expr {($g >> 24) & 255}]) ^ $T1([expr {($h >> 16) & 255}]) ^ $T2([expr {($e >> 8) & 255}]) ^ $T3([expr {$f & 255}]) ^ $RK(10)}]
    set d [expr {$T0([expr {($h >> 24) & 255}]) ^ $T1([expr {($e >> 16) & 255}]) ^ $T2([expr {($f >> 8) & 255}]) ^ $T3([expr {$g & 255}]) ^ $RK(11)}]
    set e [expr {$T0([expr {($a >> 24) & 255}]) ^ $T1([expr {($b >> 16) & 255}]) ^ $T2([expr {($c >> 8) & 255}]) ^ $T3([expr {$d & 255}]) ^ $RK(12)}]
    set f [expr {$T0([expr {($b >> 24) & 255}]) ^ $T1([expr {($c >> 16) & 255}]) ^ $T2([expr {($d >> 8) & 255}]) ^ $T3([expr {$a & 255}]) ^ $RK(13)}]
    set g [expr {$T0([expr {($c >> 24) & 255}]) ^ $T1([expr {($d >> 16) & 255}]) ^ $T2([expr {($a >> 8) & 255}]) ^ $T3([expr {$b & 255}]) ^ $RK(14)}]
    set h [expr {$T0([expr {($d >> 24) & 255}]) ^ $T1([expr {($a >> 16) & 255}]) ^ $T2([expr {($b >> 8) & 255}]) ^ $T3([expr {$c & 255}]) ^ $RK(15)}]
    set a [expr {$T0([expr {($e >> 24) & 255}]) ^ $T1([expr {($f >> 16) & 255}]) ^ $T2([expr {($g >> 8) & 255}]) ^ $T3([expr {$h & 255}]) ^ $RK(16)}]
    set b [expr {$T0([expr {($f >> 24) & 255}]) ^ $T1([expr {($g >> 16) & 255}]) ^ $T2([expr {($h >> 8) & 255}]) ^ $T3([expr {$e & 255}]) ^ $RK(17)}]
    set c [expr {$T0([expr {($g >> 24) & 255}]) ^ $T1([expr {($h >> 16) & 255}]) ^ $T2([expr {($e >> 8) & 255}]) ^ $T3([expr {$f & 255}]) ^ $RK(18)}]
    set d [expr {$T0([expr {($h >> 24) & 255}]) ^ $T1([expr {($e >> 16) & 255}]) ^ $T2([expr {($f >> 8) & 255}]) ^ $T3([expr {$g & 255}]) ^ $RK(19)}]
    set e [expr {$T0([expr {($a >> 24) & 255}]) ^ $T1([expr {($b >> 16) & 255}]) ^ $T2([expr {($c >> 8) & 255}]) ^ $T3([expr {$d & 255}]) ^ $RK(20)}]
    set f [expr {$T0([expr {($b >> 24) & 255}]) ^ $T1([expr {($c >> 16) & 255}]) ^ $T2([expr {($d >> 8) & 255}]) ^ $T3([expr {$a & 255}]) ^ $RK(21)}]
    set g [expr {$T0([expr {($c >> 24) & 255}]) ^ $T1([expr {($d >> 16) & 255}]) ^ $T2([expr {($a >> 8) & 255}]) ^ $T3([expr {$b & 255}]) ^ $RK(22)}]
    set h [expr {$T0([expr {($d >> 24) & 255}]) ^ $T1([expr {($a >> 16) & 255}]) ^ $T2([expr {($b >> 8) & 255}]) ^ $T3([expr {$c & 255}]) ^ $RK(23)}]
    set a [expr {$T0([expr {($e >> 24) & 255}]) ^ $T1([expr {($f >> 16) & 255}]) ^ $T2([expr {($g >> 8) & 255}]) ^ $T3([expr {$h & 255}]) ^ $RK(24)}]
    set b [expr {$T0([expr {($f >> 24) & 255}]) ^ $T1([expr {($g >> 16) & 255}]) ^ $T2([expr {($h >> 8) & 255}]) ^ $T3([expr {$e & 255}]) ^ $RK(25)}]
    set c [expr {$T0([expr {($g >> 24) & 255}]) ^ $T1([expr {($h >> 16) & 255}]) ^ $T2([expr {($e >> 8) & 255}]) ^ $T3([expr {$f & 255}]) ^ $RK(26)}]
    set d [expr {$T0([expr {($h >> 24) & 255}]) ^ $T1([expr {($e >> 16) & 255}]) ^ $T2([expr {($f >> 8) & 255}]) ^ $T3([expr {$g & 255}]) ^ $RK(27)}]
    set e [expr {$T0([expr {($a >> 24) & 255}]) ^ $T1([expr {($b >> 16) & 255}]) ^ $T2([expr {($c >> 8) & 255}]) ^ $T3([expr {$d & 255}]) ^ $RK(28)}]
    set f [expr {$T0([expr {($b >> 24) & 255}]) ^ $T1([expr {($c >> 16) & 255}]) ^ $T2([expr {($d >> 8) & 255}]) ^ $T3([expr {$a & 255}]) ^ $RK(29)}]
    set g [expr {$T0([expr {($c >> 24) & 255}]) ^ $T1([expr {($d >> 16) & 255}]) ^ $T2([expr {($a >> 8) & 255}]) ^ $T3([expr {$b & 255}]) ^ $RK(30)}]
    set h [expr {$T0([expr {($d >> 24) & 255}]) ^ $T1([expr {($a >> 16) & 255}]) ^ $T2([expr {($b >> 8) & 255}]) ^ $T3([expr {$c & 255}]) ^ $RK(31)}]
    set a [expr {$T0([expr {($e >> 24) & 255}]) ^ $T1([expr {($f >> 16) & 255}]) ^ $T2([expr {($g >> 8) & 255}]) ^ $T3([expr {$h & 255}]) ^ $RK(32)}]
    set b [expr {$T0([expr {($f >> 24) & 255}]) ^ $T1([expr {($g >> 16) & 255}]) ^ $T2([expr {($h >> 8) & 255}]) ^ $T3([expr {$e & 255}]) ^ $RK(33)}]
    set c [expr {$T0([expr {($g >> 24) & 255}]) ^ $T1([expr {($h >> 16) & 255}]) ^ $T2([expr {($e >> 8) & 255}]) ^ $T3([expr {$f & 255}]) ^ $RK(34)}]
    set d [expr {$T0([expr {($h >> 24) & 255}]) ^ $T1([expr {($e >> 16) & 255}]) ^ $T2([expr {($f >> 8) & 255}]) ^ $T3([expr {$g & 255}]) ^ $RK(35)}]
    set e [expr {$T0([expr {($a >> 24) & 255}]) ^ $T1([expr {($b >> 16) & 255}]) ^ $T2([expr {($c >> 8) & 255}]) ^ $T3([expr {$d & 255}]) ^ $RK(36)}]
    set f [expr {$T0([expr {($b >> 24) & 255}]) ^ $T1([expr {($c >> 16) & 255}]) ^ $T2([expr {($d >> 8) & 255}]) ^ $T3([expr {$a & 255}]) ^ $RK(37)}]
    set g [expr {$T0([expr {($c >> 24) & 255}]) ^ $T1([expr {($d >> 16) & 255}]) ^ $T2([expr {($a >> 8) & 255}]) ^ $T3([expr {$b & 255}]) ^ $RK(38)}]
    set h [expr {$T0([expr {($d >> 24) & 255}]) ^ $T1([expr {($a >> 16) & 255}]) ^ $T2([expr {($b >> 8) & 255}]) ^ $T3([expr {$c & 255}]) ^ $RK(39)}]
    set o0 [expr {$S24([expr {($e >> 24) & 255}]) ^ $S16([expr {($f >> 16) & 255}]) ^ $S8([expr {($g >> 8) & 255}]) ^ $S([expr {$h & 255}]) ^ $RK(40)}]
    set o1 [expr {$S24([expr {($f >> 24) & 255}]) ^ $S16([expr {($g >> 16) & 255}]) ^ $S8([expr {($h >> 8) & 255}]) ^ $S([expr {$e & 255}]) ^ $RK(41)}]
    set o2 [expr {$S24([expr {($g >> 24) & 255}]) ^ $S16([expr {($h >> 16) & 255}]) ^ $S8([expr {($e >> 8) & 255}]) ^ $S([expr {$f & 255}]) ^ $RK(42)}]
    set o3 [expr {$S24([expr {($h >> 24) & 255}]) ^ $S16([expr {($e >> 16) & 255}]) ^ $S8([expr {($f >> 8) & 255}]) ^ $S([expr {$g & 255}]) ^ $RK(43)}]
    return [list $o0 $o1 $o2 $o3]
}

# multiply (x0..x3) by H, 8-bit Shoup tables: process bytes 15..0
proc ghash_mul {x0 x1 x2 x3} {
    global M0 M1 M2 M3 R8
    set n [expr {$x3 & 255}]
    set a $M0($n); set b $M1($n); set c $M2($n); set d $M3($n)
    set n [expr {($x3 >> 8) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x3 >> 16) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x3 >> 24) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {$x2 & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x2 >> 8) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x2 >> 16) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x2 >> 24) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {$x1 & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x1 >> 8) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x1 >> 16) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x1 >> 24) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {$x0 & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x0 >> 8) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x0 >> 16) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    set n [expr {($x0 >> 24) & 255}]; set r [expr {$d & 255}]
    set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($n)}]
    set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($n)}]
    set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($n)}]
    set a [expr {(($a >> 8) & 0xffffff) ^ $R8($r) ^ $M0($n)}]
    return [list $a $b $c $d]
}

# GHASH tables for H = E(K, 0): M0..M3(b) = b*H (byte bit 7 = x^0), as 4 words
proc ghash_init {} {
    global M0 M1 M2 M3
    foreach {a b c d} [aes_enc 0 0 0 0] break
    set M0(128) $a; set M1(128) $b; set M2(128) $c; set M3(128) $d
    foreach i {64 32 16 8 4 2 1} {
        set j [expr {$i * 2}]
        set a $M0($j); set b $M1($j); set c $M2($j); set d $M3($j)
        set t [expr {($d & 1) ? 0xe1000000 : 0}]
        set d [expr {(($d >> 1) & 0x7fffffff) | (($c & 1) << 31)}]
        set c [expr {(($c >> 1) & 0x7fffffff) | (($b & 1) << 31)}]
        set b [expr {(($b >> 1) & 0x7fffffff) | (($a & 1) << 31)}]
        set a [expr {(($a >> 1) & 0x7fffffff) ^ $t}]
        set M0($i) $a; set M1($i) $b; set M2($i) $c; set M3($i) $d
    }
    set M0(0) 0; set M1(0) 0; set M2(0) 0; set M3(0) 0
    foreach i {2 4 8 16 32 64 128} {
        for {set j 1} {$j < $i} {incr j} {
            set k [expr {$i + $j}]
            set M0($k) [expr {$M0($i) ^ $M0($j)}]; set M1($k) [expr {$M1($i) ^ $M1($j)}]
            set M2($k) [expr {$M2($i) ^ $M2($j)}]; set M3($k) [expr {$M3($i) ^ $M3($j)}]
        }
    }
}

proc ghash_words {y words} {
    foreach {a b c d} $y break
    foreach {p q r s} $words {
        foreach {a b c d} [ghash_mul [expr {$a ^ $p}] [expr {$b ^ $q}] [expr {$c ^ $r}] [expr {$d ^ $s}]] break
    }
    return [list $a $b $c $d]
}

proc _words {data} {
    set n [string length $data]
    set pad [expr {(16 - $n % 16) % 16}]
    if {$pad} { append data [binary format x$pad] }
    binary scan $data I* w
    return $w
}

set ::GCM_KEY ""
# AES-GCM with a 16-byte IV (UniFi informs). Returns ciphertext+tag. decrypt=1: plaintext, tag not checked.
proc gcm_crypt {keyhex iv aad data {decrypt 0}} {
    if {$keyhex != $::GCM_KEY} { aes_set_key $keyhex; ghash_init; set ::GCM_KEY $keyhex }
    binary scan $iv I4 ivw
    set j0 [ghash_words {0 0 0 0} [concat $ivw [list 0 0 0 128]]]
    foreach {c0 c1 c2 c3} $j0 break
    set n [string length $data]
    set ctr $c3
    set y {0 0 0 0}
    if {!$decrypt} { set y [ghash_words $y [_words $aad]] }
    foreach {ya yb yc yd} $y break
    set out ""
    set full [expr {$n / 16}]
    set blk 0
    foreach {p q r s} [_words $data] {
        set ctr [expr {($ctr + 1) & 0xffffffff}]
        foreach {k0 k1 k2 k3} [aes_enc $c0 $c1 $c2 $ctr] break
        set p [expr {$p ^ $k0}]; set q [expr {$q ^ $k1}]; set r [expr {$r ^ $k2}]; set s [expr {$s ^ $k3}]
        set cb [binary format IIII $p $q $r $s]
        if {$blk == $full} {
            # final partial block: hash the real ciphertext bytes, zero padded
            set cb [string range $cb 0 [expr {$n % 16 - 1}]]
            foreach {p q r s} [_words $cb] break
        }
        append out $cb
        if {!$decrypt} {
            foreach {ya yb yc yd} [ghash_mul [expr {$ya ^ $p}] [expr {$yb ^ $q}] [expr {$yc ^ $r}] [expr {$yd ^ $s}]] break
        }
        incr blk
    }
    if {$decrypt} { return $out }
    set alen [string length $aad]
    foreach {ya yb yc yd} [ghash_mul $ya [expr {$yb ^ ($alen * 8)}] $yc [expr {$yd ^ ($n * 8)}]] break
    foreach {t0 t1 t2 t3} [aes_enc $c0 $c1 $c2 $c3] break
    append out [binary format IIII [expr {$ya ^ $t0}] [expr {$yb ^ $t1}] [expr {$yc ^ $t2}] [expr {$yd ^ $t3}]]
    return $out
}

# ---- precomputed keystream: the AES half of GCM does not depend on the data, so the informer computes
# it during idle time for the NEXT message's IV. Each IV/keystream is used for exactly one message.
proc ks_rand16 {} {
    set out ""
    for {set i 0} {$i < 4} {incr i} {
        append out [binary format I [expr {(int(rand() * 65536) * 65536 + int(rand() * 65536)) ^ [clock clicks]}]]
    }
    return $out
}
proc ks_reset {keyhex} {
    global KS
    if {$keyhex != $::GCM_KEY} { aes_set_key $keyhex; ghash_init; set ::GCM_KEY $keyhex }
    set KS(key) $keyhex
    set KS(iv) [ks_rand16]
    binary scan $KS(iv) I4 ivw
    set KS(j0) [ghash_words {0 0 0 0} [concat $ivw [list 0 0 0 128]]]
    foreach {c0 c1 c2 c3} $KS(j0) break
    set KS(tagmask) [aes_enc $c0 $c1 $c2 $c3]
    set KS(stream) {}
    set KS(n) 0
    set KS(ctr) $c3
}
proc ks_fill {nblocks} {
    global KS
    foreach {c0 c1 c2 c3} $KS(j0) break
    set ctr $KS(ctr)
    for {set i 0} {$i < $nblocks} {incr i} {
        set ctr [expr {($ctr + 1) & 0xffffffff}]
        foreach {k0 k1 k2 k3} [aes_enc $c0 $c1 $c2 $ctr] break
        lappend KS(stream) $k0 $k1 $k2 $k3
    }
    set KS(ctr) $ctr
    incr KS(n) $nblocks
}
# IV the next gcm_seal will use (header/AAD must be built before sealing)
proc ks_iv {keyhex} {
    global KS
    if {![info exists KS(key)] || $KS(key) != $keyhex} { ks_reset $keyhex }
    return $KS(iv)
}
proc ks_level {} { if {[info exists ::KS(n)]} { return $::KS(n) }; return 0 }
# encrypt+tag with the prepared IV/keystream; returns ciphertext+tag and arms a fresh IV
proc gcm_seal {keyhex aad data} {
    global KS
    ks_iv $keyhex
    set n [string length $data]
    set need [expr {($n + 15) / 16}]
    if {$KS(n) < $need} { ks_fill [expr {$need - $KS(n)}] }
    set y [ghash_words {0 0 0 0} [_words $aad]]
    foreach {ya yb yc yd} $y break
    set full [expr {$n / 16}]
    set blk 0
    set out ""
    foreach {p q r s} [_words $data] {k0 k1 k2 k3} $KS(stream) {
        if {$blk >= $need} break
        set p [expr {$p ^ $k0}]; set q [expr {$q ^ $k1}]; set r [expr {$r ^ $k2}]; set s [expr {$s ^ $k3}]
        set cb [binary format IIII $p $q $r $s]
        if {$blk == $full} {
            set cb [string range $cb 0 [expr {$n % 16 - 1}]]
            foreach {p q r s} [_words $cb] break
        }
        append out $cb
        foreach {ya yb yc yd} [ghash_mul [expr {$ya ^ $p}] [expr {$yb ^ $q}] [expr {$yc ^ $r}] [expr {$yd ^ $s}]] break
        incr blk
    }
    set alen [string length $aad]
    foreach {ya yb yc yd} [ghash_mul $ya [expr {$yb ^ ($alen * 8)}] $yc [expr {$yd ^ ($n * 8)}]] break
    foreach {t0 t1 t2 t3} $KS(tagmask) break
    append out [binary format IIII [expr {$ya ^ $t0}] [expr {$yb ^ $t1}] [expr {$yc ^ $t2}] [expr {$yd ^ $t3}]]
    ks_reset $keyhex
    return $out
}


# ---- speed-tuned replacements (generated, inlined: no per-block proc call / list building)
# counter mode: rounds 1-2 only depend on the lowest counter byte within 256 blocks, so most of them is reused
proc ks_fill {nblocks} {
    global KS RK T0 T1 T2 T3 S S8 S16 S24
    foreach {c0 c1 c2 c3} $KS(j0) break
    set ctr $KS(ctr)
    set hi x
    for {set i 0} {$i < $nblocks} {incr i} {
        set ctr [expr {($ctr + 1) & 0xffffffff}]
        set d_ [expr {$ctr ^ $RK(3)}]
        if {[string compare $hi [expr {$d_ & 0xffffff00}]]} {
            # everything in rounds 1-2 that does not depend on the lowest counter byte
            set hi [expr {$d_ & 0xffffff00}]
            set a_ [expr {$c0 ^ $RK(0)}]; set b_ [expr {$c1 ^ $RK(1)}]; set c_ [expr {$c2 ^ $RK(2)}]
            set e0 [expr {$T0([expr {($a_ >> 24) & 255}]) ^ $T1([expr {($b_ >> 16) & 255}]) ^ $T2([expr {($c_ >> 8) & 255}]) ^ $RK(4)}]
            set f [expr {$T0([expr {($b_ >> 24) & 255}]) ^ $T1([expr {($c_ >> 16) & 255}]) ^ $T2([expr {($d_ >> 8) & 255}]) ^ $T3([expr {$a_ & 255}]) ^ $RK(5)}]
            set g [expr {$T0([expr {($c_ >> 24) & 255}]) ^ $T1([expr {($d_ >> 16) & 255}]) ^ $T2([expr {($a_ >> 8) & 255}]) ^ $T3([expr {$b_ & 255}]) ^ $RK(6)}]
            set h [expr {$T0([expr {($d_ >> 24) & 255}]) ^ $T1([expr {($a_ >> 16) & 255}]) ^ $T2([expr {($b_ >> 8) & 255}]) ^ $T3([expr {$c_ & 255}]) ^ $RK(7)}]
            set a0 [expr {$T1([expr {($f >> 16) & 255}]) ^ $T2([expr {($g >> 8) & 255}]) ^ $T3([expr {$h & 255}]) ^ $RK(8)}]
            set b0 [expr {$T0([expr {($f >> 24) & 255}]) ^ $T1([expr {($g >> 16) & 255}]) ^ $T2([expr {($h >> 8) & 255}]) ^ $RK(9)}]
            set cc0 [expr {$T0([expr {($g >> 24) & 255}]) ^ $T1([expr {($h >> 16) & 255}]) ^ $T3([expr {$f & 255}]) ^ $RK(10)}]
            set d0 [expr {$T0([expr {($h >> 24) & 255}]) ^ $T2([expr {($f >> 8) & 255}]) ^ $T3([expr {$g & 255}]) ^ $RK(11)}]
        }
        set e [expr {$e0 ^ $T3([expr {$d_ & 255}])}]
        set a_ [expr {$a0 ^ $T0([expr {($e >> 24) & 255}])}]; set b_ [expr {$b0 ^ $T3([expr {$e & 255}])}]
        set c_ [expr {$cc0 ^ $T2([expr {($e >> 8) & 255}])}]; set d_ [expr {$d0 ^ $T1([expr {($e >> 16) & 255}])}]
        set p_ [expr {$T0([expr {($a_ >> 24) & 255}]) ^ $T1([expr {($b_ >> 16) & 255}]) ^ $T2([expr {($c_ >> 8) & 255}]) ^ $T3([expr {$d_ & 255}]) ^ $RK(12)}]
        set q_ [expr {$T0([expr {($b_ >> 24) & 255}]) ^ $T1([expr {($c_ >> 16) & 255}]) ^ $T2([expr {($d_ >> 8) & 255}]) ^ $T3([expr {$a_ & 255}]) ^ $RK(13)}]
        set r_ [expr {$T0([expr {($c_ >> 24) & 255}]) ^ $T1([expr {($d_ >> 16) & 255}]) ^ $T2([expr {($a_ >> 8) & 255}]) ^ $T3([expr {$b_ & 255}]) ^ $RK(14)}]
        set s_ [expr {$T0([expr {($d_ >> 24) & 255}]) ^ $T1([expr {($a_ >> 16) & 255}]) ^ $T2([expr {($b_ >> 8) & 255}]) ^ $T3([expr {$c_ & 255}]) ^ $RK(15)}]
        set a_ [expr {$T0([expr {($p_ >> 24) & 255}]) ^ $T1([expr {($q_ >> 16) & 255}]) ^ $T2([expr {($r_ >> 8) & 255}]) ^ $T3([expr {$s_ & 255}]) ^ $RK(16)}]
        set b_ [expr {$T0([expr {($q_ >> 24) & 255}]) ^ $T1([expr {($r_ >> 16) & 255}]) ^ $T2([expr {($s_ >> 8) & 255}]) ^ $T3([expr {$p_ & 255}]) ^ $RK(17)}]
        set c_ [expr {$T0([expr {($r_ >> 24) & 255}]) ^ $T1([expr {($s_ >> 16) & 255}]) ^ $T2([expr {($p_ >> 8) & 255}]) ^ $T3([expr {$q_ & 255}]) ^ $RK(18)}]
        set d_ [expr {$T0([expr {($s_ >> 24) & 255}]) ^ $T1([expr {($p_ >> 16) & 255}]) ^ $T2([expr {($q_ >> 8) & 255}]) ^ $T3([expr {$r_ & 255}]) ^ $RK(19)}]
        set p_ [expr {$T0([expr {($a_ >> 24) & 255}]) ^ $T1([expr {($b_ >> 16) & 255}]) ^ $T2([expr {($c_ >> 8) & 255}]) ^ $T3([expr {$d_ & 255}]) ^ $RK(20)}]
        set q_ [expr {$T0([expr {($b_ >> 24) & 255}]) ^ $T1([expr {($c_ >> 16) & 255}]) ^ $T2([expr {($d_ >> 8) & 255}]) ^ $T3([expr {$a_ & 255}]) ^ $RK(21)}]
        set r_ [expr {$T0([expr {($c_ >> 24) & 255}]) ^ $T1([expr {($d_ >> 16) & 255}]) ^ $T2([expr {($a_ >> 8) & 255}]) ^ $T3([expr {$b_ & 255}]) ^ $RK(22)}]
        set s_ [expr {$T0([expr {($d_ >> 24) & 255}]) ^ $T1([expr {($a_ >> 16) & 255}]) ^ $T2([expr {($b_ >> 8) & 255}]) ^ $T3([expr {$c_ & 255}]) ^ $RK(23)}]
        set a_ [expr {$T0([expr {($p_ >> 24) & 255}]) ^ $T1([expr {($q_ >> 16) & 255}]) ^ $T2([expr {($r_ >> 8) & 255}]) ^ $T3([expr {$s_ & 255}]) ^ $RK(24)}]
        set b_ [expr {$T0([expr {($q_ >> 24) & 255}]) ^ $T1([expr {($r_ >> 16) & 255}]) ^ $T2([expr {($s_ >> 8) & 255}]) ^ $T3([expr {$p_ & 255}]) ^ $RK(25)}]
        set c_ [expr {$T0([expr {($r_ >> 24) & 255}]) ^ $T1([expr {($s_ >> 16) & 255}]) ^ $T2([expr {($p_ >> 8) & 255}]) ^ $T3([expr {$q_ & 255}]) ^ $RK(26)}]
        set d_ [expr {$T0([expr {($s_ >> 24) & 255}]) ^ $T1([expr {($p_ >> 16) & 255}]) ^ $T2([expr {($q_ >> 8) & 255}]) ^ $T3([expr {$r_ & 255}]) ^ $RK(27)}]
        set p_ [expr {$T0([expr {($a_ >> 24) & 255}]) ^ $T1([expr {($b_ >> 16) & 255}]) ^ $T2([expr {($c_ >> 8) & 255}]) ^ $T3([expr {$d_ & 255}]) ^ $RK(28)}]
        set q_ [expr {$T0([expr {($b_ >> 24) & 255}]) ^ $T1([expr {($c_ >> 16) & 255}]) ^ $T2([expr {($d_ >> 8) & 255}]) ^ $T3([expr {$a_ & 255}]) ^ $RK(29)}]
        set r_ [expr {$T0([expr {($c_ >> 24) & 255}]) ^ $T1([expr {($d_ >> 16) & 255}]) ^ $T2([expr {($a_ >> 8) & 255}]) ^ $T3([expr {$b_ & 255}]) ^ $RK(30)}]
        set s_ [expr {$T0([expr {($d_ >> 24) & 255}]) ^ $T1([expr {($a_ >> 16) & 255}]) ^ $T2([expr {($b_ >> 8) & 255}]) ^ $T3([expr {$c_ & 255}]) ^ $RK(31)}]
        set a_ [expr {$T0([expr {($p_ >> 24) & 255}]) ^ $T1([expr {($q_ >> 16) & 255}]) ^ $T2([expr {($r_ >> 8) & 255}]) ^ $T3([expr {$s_ & 255}]) ^ $RK(32)}]
        set b_ [expr {$T0([expr {($q_ >> 24) & 255}]) ^ $T1([expr {($r_ >> 16) & 255}]) ^ $T2([expr {($s_ >> 8) & 255}]) ^ $T3([expr {$p_ & 255}]) ^ $RK(33)}]
        set c_ [expr {$T0([expr {($r_ >> 24) & 255}]) ^ $T1([expr {($s_ >> 16) & 255}]) ^ $T2([expr {($p_ >> 8) & 255}]) ^ $T3([expr {$q_ & 255}]) ^ $RK(34)}]
        set d_ [expr {$T0([expr {($s_ >> 24) & 255}]) ^ $T1([expr {($p_ >> 16) & 255}]) ^ $T2([expr {($q_ >> 8) & 255}]) ^ $T3([expr {$r_ & 255}]) ^ $RK(35)}]
        set p_ [expr {$T0([expr {($a_ >> 24) & 255}]) ^ $T1([expr {($b_ >> 16) & 255}]) ^ $T2([expr {($c_ >> 8) & 255}]) ^ $T3([expr {$d_ & 255}]) ^ $RK(36)}]
        set q_ [expr {$T0([expr {($b_ >> 24) & 255}]) ^ $T1([expr {($c_ >> 16) & 255}]) ^ $T2([expr {($d_ >> 8) & 255}]) ^ $T3([expr {$a_ & 255}]) ^ $RK(37)}]
        set r_ [expr {$T0([expr {($c_ >> 24) & 255}]) ^ $T1([expr {($d_ >> 16) & 255}]) ^ $T2([expr {($a_ >> 8) & 255}]) ^ $T3([expr {$b_ & 255}]) ^ $RK(38)}]
        set s_ [expr {$T0([expr {($d_ >> 24) & 255}]) ^ $T1([expr {($a_ >> 16) & 255}]) ^ $T2([expr {($b_ >> 8) & 255}]) ^ $T3([expr {$c_ & 255}]) ^ $RK(39)}]
        set k0 [expr {$S24([expr {($p_ >> 24) & 255}]) ^ $S16([expr {($q_ >> 16) & 255}]) ^ $S8([expr {($r_ >> 8) & 255}]) ^ $S([expr {$s_ & 255}]) ^ $RK(40)}]
        set k1 [expr {$S24([expr {($q_ >> 24) & 255}]) ^ $S16([expr {($r_ >> 16) & 255}]) ^ $S8([expr {($s_ >> 8) & 255}]) ^ $S([expr {$p_ & 255}]) ^ $RK(41)}]
        set k2 [expr {$S24([expr {($r_ >> 24) & 255}]) ^ $S16([expr {($s_ >> 16) & 255}]) ^ $S8([expr {($p_ >> 8) & 255}]) ^ $S([expr {$q_ & 255}]) ^ $RK(42)}]
        set k3 [expr {$S24([expr {($s_ >> 24) & 255}]) ^ $S16([expr {($p_ >> 16) & 255}]) ^ $S8([expr {($q_ >> 8) & 255}]) ^ $S([expr {$r_ & 255}]) ^ $RK(43)}]
        lappend KS(stream) $k0 $k1 $k2 $k3
    }
    set KS(ctr) $ctr
    incr KS(n) $nblocks
}
proc gcm_seal {keyhex aad data} {
    global KS M0 M1 M2 M3 R8
    ks_iv $keyhex
    set n [string length $data]
    set need [expr {($n + 15) / 16}]
    if {$KS(n) < $need} { ks_fill [expr {$need - $KS(n)}] }
    set y [ghash_words {0 0 0 0} [_words $aad]]
    foreach {ya yb yc yd} $y break
    set full [expr {$n / 16}]
    set blk 0
    set out ""
    foreach {p q r0 s} [_words $data] {k0 k1 k2 k3} $KS(stream) {
        if {$blk >= $need} break
        set p [expr {$p ^ $k0}]; set q [expr {$q ^ $k1}]; set r0 [expr {$r0 ^ $k2}]; set s [expr {$s ^ $k3}]
        if {$blk == $full} {
            set cb [string range [binary format IIII $p $q $r0 $s] 0 [expr {$n % 16 - 1}]]
            foreach {p q r0 s} [_words $cb] break
            append out $cb
        } else {
            append out [binary format IIII $p $q $r0 $s]
        }
        set x0 [expr {$ya ^ $p}]; set x1 [expr {$yb ^ $q}]; set x2 [expr {$yc ^ $r0}]; set x3 [expr {$yd ^ $s}]
        set gn [expr {$x3 & 255}]
        set a $M0($gn); set b $M1($gn); set c $M2($gn); set d $M3($gn)
        set gn [expr {($x3 >> 8) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x3 >> 16) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x3 >> 24) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {$x2 & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x2 >> 8) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x2 >> 16) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x2 >> 24) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {$x1 & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x1 >> 8) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x1 >> 16) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x1 >> 24) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {$x0 & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x0 >> 8) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x0 >> 16) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set gn [expr {($x0 >> 24) & 255}]; set gr [expr {$d & 255}]
        set d [expr {((($d >> 8) & 0xffffff) | (($c & 255) << 24)) ^ $M3($gn)}]
        set c [expr {((($c >> 8) & 0xffffff) | (($b & 255) << 24)) ^ $M2($gn)}]
        set b [expr {((($b >> 8) & 0xffffff) | (($a & 255) << 24)) ^ $M1($gn)}]
        set a [expr {(($a >> 8) & 0xffffff) ^ $R8($gr) ^ $M0($gn)}]
        set ya $a; set yb $b; set yc $c; set yd $d
        incr blk
    }
    set alen [string length $aad]
    foreach {ya yb yc yd} [ghash_mul $ya [expr {$yb ^ ($alen * 8)}] $yc [expr {$yd ^ ($n * 8)}]] break
    foreach {t0 t1 t2 t3} $KS(tagmask) break
    append out [binary format IIII [expr {$ya ^ $t0}] [expr {$yb ^ $t1}] [expr {$yc ^ $t2}] [expr {$yd ^ $t3}]]
    ks_reset $keyhex
    return $out
}

aes_init_tables
