rule DragonsGate_SharedConstant_LFSR_Hunt_20261120
{
    meta:
        description = "Suspicious gated downloader, LFSR seed and either legacy or newer 32-byte constant"
        author = "Luke Acha: https://github.com/securitymagic/remnux/tree/main/DragonsGateLoader"
        date = "2026-12-09"

    strings:
        $constant1= {
            0F E7 E7 1C A4 52 75 33
            49 8D A9 D3 D9 9D 0E 43
            7C 7D 25 79 74 20 E0 7D
            FB F5 06 AA 53 CF C3 6D
        }

        $constant2= {
            36 BF 90 8A 11 86 86 21
            78 DD C6 5D 74 51 E5 49
            55 35 42 FF D1 E4 03 7F
            DA B5 59 D4 CE 73 18 97
        }

        $constant3= { FC E3 F2 3A 93 1A 2C 59 32 01 34 7D 66 4D EF B1 7F 69 00 4F 33 78 89 07 70 69 AB 14 9C 2F 32 6F }
        $constant4= { 42 46 45 41 34 45 45 38 45 46 39 33 34 42 45 37 41 32 42 34 43 36 34 41 30 42 41 44 31 45 39 32 }
        $lfsr_seed = { 00 00 00 95 }

    condition:
        uint16(0) == 0x5A4D and
        $lfsr_seed and
        any of ($constant*)
}
