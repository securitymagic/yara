rule DragonsGate_AVDetector_SipHash_Blocklist
{
    meta:
        description = "DragonsGate AV/EDR process detector. SipHash key, sorted hash tables, flag-building export and NtQuerySystemInformation process walk"
        author = "Luke Acha"
        date = "2026-12-14"
        reference_sha256 = "c148f25b8369107724670ea9e7dc42aefc616009027e1693f2cfb7dad6e5eafb"

    strings:
        // 16-byte SipHash key at 0x100273B0
        $key = { 0B 21 AC 23 47 7E A2 18 BF 03 33 03 5B FF 0F E5 }

        // Export 2 loop: bt-mask 0x1F6D over 14 family bits, shl/or into the flag word
        $flags = { BD 6D 1F 00 00 [1-6] 83 C6 10 39 FE 0F 84 ?? ?? ?? ?? 31 DB EB ?? 90 43 83 FB 0E 74 ?? 89 D8 83 E0 0D 83 F8 01 0F 94 C0 83 FB 0D 0F 93 C1 08 C1 75 ?? 0F A3 DD 73 }

        // flag word masked with 0xFFFFDFFD
        $mask = { 81 25 ?? ?? ?? ?? FD DF FF FF }

        // NtQuerySystemInformation(5) with 0x10000 buffer, doubled on STATUS_INFO_LENGTH_MISMATCH
        $nt = { 5? 5? 5? 6A 05 FF 54 24 ?? 85 C0 }
        $nt_mismatch = { 3D 04 00 00 C0 }

        // sorted 64-bit SipHash blocklist entries
        $h_00 = { 7C E5 4E 2F E4 5D C0 01 }
        $h_01 = { 89 20 02 E3 BC 1C E2 7B }
        $h_02 = { 39 74 AA DD C1 BC 57 0E }
        $h_03 = { A9 6D C1 F7 3C D4 9C 66 }
        $h_04 = { E1 E2 6F C6 9A 7D 07 8C }
        $h_05 = { 96 1A 66 6A 76 AE 31 E8 }
        $h_06 = { 57 AB 02 CC 1A C1 69 07 }
        $h_07 = { 29 00 65 D1 2A 40 0B 0B }
        $h_08 = { 3A CB 9F 1A 13 CE FE 0E }
        $h_09 = { 36 0F 35 C0 A2 D9 C2 13 }
        $h_10 = { 55 49 28 10 83 BB D3 22 }
        $h_11 = { 8A 80 C3 86 4B 9B FF 28 }
        $h_12 = { 0C B6 56 B8 17 99 7D 33 }
        $h_13 = { 7E 2C A9 A9 A4 E8 E0 41 }
        $h_14 = { E3 A3 3E 99 A7 87 FF 4B }
        $h_15 = { 16 09 43 21 A7 B7 35 53 }
        $h_16 = { AD 74 61 81 71 70 3F 5E }
        $h_17 = { BB 5F 3B 34 EC CC C7 61 }
        $h_18 = { 15 C8 27 D0 7C 1E 59 68 }
        $h_19 = { 05 E2 3D 3F 50 46 E9 77 }
        $h_20 = { FE 00 F7 37 4A 6B 36 84 }
        $h_21 = { FF 18 93 68 AC 12 49 8B }
        $h_22 = { B3 18 F9 F1 49 DF E7 93 }
        $h_23 = { 0A 57 50 C1 35 78 9F 9D }
        $h_24 = { 5B DC B6 33 3B 82 28 A8 }
        $h_25 = { FE 46 00 E8 F0 CD 0D BE }
        $h_26 = { B4 5A E4 C9 87 4F B4 CE }
        $h_27 = { CC C0 1D 8B 5D D4 C5 D7 }
        $h_28 = { 78 86 A4 E3 71 2F 45 DB }
        $h_29 = { D2 DB 99 AF B6 25 31 E8 }
        $h_30 = { 9E 29 D6 33 B2 28 0D F3 }
        $h_31 = { 7C AB D1 FF B7 33 EC 7C }
        $h_32 = { A4 23 96 16 4D A4 18 2B }
        $h_33 = { D8 19 F8 4E 90 F6 62 4E }
        $h_34 = { ED CC E0 FF 93 52 45 E2 }
        $h_35 = { 7D 5C 9B 74 A5 ED 23 A0 }
        $h_36 = { A2 29 5E D3 EB 15 57 1E }
        $h_37 = { 27 E4 10 12 93 5D BB AC }
        $h_38 = { E5 04 C6 7A 2A A9 A2 06 }
        $h_39 = { B5 45 C9 51 FB 28 EB 17 }
        $h_40 = { B8 D5 8A CC 32 62 3D 91 }
        $h_41 = { 73 9E C8 0C 99 9D 73 A2 }
        $h_42 = { E8 78 5E 29 EC 41 33 B9 }
        $h_43 = { F3 78 D0 BF BA 13 A5 4B }
        $h_44 = { 4C 27 70 85 5A 26 54 7F }
        $h_45 = { 40 53 56 9C 30 8E 6E 19 }
        $h_46 = { 53 F8 63 D1 F7 89 DE B8 }

    condition:
        uint16(0) == 0x5A4D and
        (
            $key or
            $flags or
            12 of ($h_*) or
            ($mask and $nt and $nt_mismatch)
        )
}
