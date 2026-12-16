rule DragonsGate_Nim_Installer
{
    meta:
        description = "Nim installer for DragonsGate"
        author = "Luke Acha"
        date = "2026-12-15"
        reference = "32df808b6143ee60b12c40815e62679b63ac2040b69cd375975dd94fe60b49dd"
        note = "AI augmented analysis: Nim string records are <len|0x40000000> + bytes; messages kept as plain ASCII"

    strings:
        $n202 = "Network: optional download was offered (HTTP 202)." ascii
        $n200 = "Network: standard install path (HTTP 200)." ascii
        $nhttp = "Network: catalog returned HTTP " ascii
        $nunr = "Network: catalog unreachable " ascii
        $skip = "Online extras were skipped. You can still finish" ascii
        $retry = "Retrying download (" ascii
        $pk1a = ".pk1" ascii
        $sil1 = "/SILENT" ascii
        $sil2 = "--SILENT" ascii
        $q1 = "&sku=" ascii
        $q2 = "&mat=" ascii
        $q3 = "&rev=" ascii
        $q4 = "&key=" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 256MB and
        (
            ( 2 of ($n202, $n200, $nhttp, $nunr) ) or
            ( 2 of ($n202, $n200, $nhttp, $nunr, $skip, $retry) and ($pk1a or 1 of ($sil*)) ) or
            ( all of ($q*) and $pk1a and 1 of ($sil*) ) or
            ( all of ($q*) and ($skip or $retry) )
        )
}
