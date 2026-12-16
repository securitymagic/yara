rule DragonsGate_FSharp_Loader
{
    meta:
        description = "Packed .NET (F#) installer with LCG-obfuscated strings and an LCG/ROR/SUB/XOR-encrypted embedded PE resource."
        author = "Luke Acha"
        date = "2026-12-16"
        reference = "902922fd7e688ea1b5230ee03ae863897eea790298ac8d35d923c9f92208226b"
        note = "AI augmented analysis: IL: ldc.i4 1664525 / mul / ldc.i4 1013904223 / add (LCG) is the shared constant; seeds and multipliers vary per build"

    strings:
        // ldc.i4 1664525 ; mul ; ldc.i4 1013904223 ; add
        $lcg = { 20 0D 66 19 00 5A 20 5F F3 6E 3C 58 }
        // x ^ (x >> 11 ...) : ldc.i4.s 11 ; shr
        $shr11 = { 1F 0B 64 }
        // ror 2 / rol 6 merge : ldc.i4.2 shr ... ldc.i4.6 shl or
        $rot = { 1F 06 62 60 }
        $net = "_CorExeMain" ascii
        $fs = "FSharp" ascii
        $va = "VirtualAlloc" ascii wide
        $res = /[0-9a-f]{16}\.bin/ ascii wide
        $costura = "costura." ascii wide nocase
        $uninst = "TungstenCook" ascii wide

    condition:
        uint16(0) == 0x5A4D and $net and filesize < 20MB and
        #lcg >= 5 and $shr11 and
        (
            ($fs and $res) or
            ($va and $res) or
            $uninst or
            ($costura and $rot)
        )
}
