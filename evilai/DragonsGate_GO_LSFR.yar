rule DragonsGate_Go_Installer_LFSR_ProcessHash_StrDec
{
    meta:
        description = "DragonsGate Go (GOOS=windows GOARCH=386) installer: LFSR (seed 0x95000000, taps 0x60000), custom 32-bit process-name hash (scanhash.Digest) and rolling-XOR string decoder (strDec)"
        author = "Luke Acha"
        date = "2026-12-14"
        sample = "01b14065a8a64727e68bd63dcb7090ab91ad700e685583aee794d790e5245ae8"
        note = "Go codegen differs from the Delphi/FPC loaders, so only the algorithm constants are shared; byte patterns use register wildcards"

    strings:
        // flow.mixBits: LFSR seed 0x95000000 and tap mask 0x60000 tested against bit 31
        $lfsr_seed = { BB 00 00 00 95 EB ?? 8D 4E 01 }
        $lfsr_tap  = { F7 ?? 00 00 00 80 74 ?? BB 00 00 06 00 D3 E3 F7 ?? 00 00 00 80 74 ?? 46 }

        // flow.generated.strDec: out[i] = (i*0x1f + 0x11) ^ cipher[i] ^ key[i % len(key)]
        $strdec = { 0F B6 14 2A 31 D7 89 F2 C1 E6 05 29 D6 83 C6 11 31 FE }

        // scanhash.Digest: h = (c + h) * 0x401; h ^= h >> 6 over lowercased bytes
        $dg_step = { 01 ?? 89 ?? C1 E? 0A 8D ?? ?? 89 ?? C1 E? 06 31 ?? }
        // finalisation: h*9, h ^= h>>11, h*0x8001, then rotate and multiply by 0x85EBCA6B
        $dg_fin  = { C1 E? 0B [0-6] 31 ?? 89 ?? C1 E? 0F 01 ?? 31 ?? D3 C2 69 D2 6B CA EB 85 }

        // flow.scanProcessHashes / category sets: hash constants and XOR masks
        $mask_a  = { BA 12 46 D9 }
        $mask_b  = { 7D BC 9C A7 }
        $seed_a  = { C7 AE DA 7E }
        $seed_b  = { F8 F0 80 F0 }

        // Go build markers
        $go1 = "Go buildinf:" ascii
        $go2 = "GOARCH=386" ascii

    condition:
        uint16(0) == 0x5A4D and
        ($go1 or $go2) and
        (
            ($lfsr_seed and $lfsr_tap) or
            ($strdec and $dg_step and $dg_fin) or
            (3 of ($lfsr_seed, $lfsr_tap, $strdec, $dg_step, $dg_fin) and 2 of ($seed_a, $seed_b, $mask_a, $mask_b))
        )
}
