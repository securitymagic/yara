rule DragonsGate_NSIS_ROllingXOR
{
    meta:
        description = "Trojanized NSIS plugin (nsunzip.dll build): FNV-1a hashed kernel32/user32 imports for process enumeration/termination, plus rolling-XOR stack string decoder, and a salted SHA-256 table of AV/security process names (vendor id XORed into first 4 digest bytes) (cipher[i] = plain[i] ^ (start + i))"
        author = "Luke Acha"
        date = "2026-12-16"
        reference = "81df5655d9e8c0fc367f5f2328c24cc6c3946eb9e9fa20fc4e7ebe35f89e01bd (from NSIS 5ff7ccf319ecf4327fdee128dd04ff143b7fee1f506bbaba2c885828e00757fb, signer Softzpub LLC)"
        note = "AI Augmented analysis: Hashes: CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, TerminateProcess (kernel32), FindWindowExW (user32)"

    strings:
        $h_snap = { 68 B5 76 57 18 }
        $h_p32f = { 68 08 B8 81 0E }
        $h_p32n = { 68 3F 12 E5 AB }
        $h_term = { 68 59 EE 4E F8 }
        $h_find = { 68 9C 93 22 D2 }
        // FNV-1a over export name: xor eax,ecx ; imul ecx,eax,0x01000193
        $fnv = { B9 C5 9D 1C 81 [0-8] 0F B6 04 16 33 C1 69 C8 93 01 00 01 }
        // rolling-XOR decoder: lea eax,[ebx+K]; xor al,[ecx+edi]; mov [ecx],al
        $rx = { 8D 43 ?? 32 04 39 43 88 01 3B DA }
        $rx2 = { 8D 43 ?? 32 04 39 }
        // salt + start of the 261-entry salted SHA-256 AV/security-process name table
        $salt = { 03 9F 57 6E 0B FC C4 1A 61 C5 C2 A8 90 DC 8D D3 90 BA 0A F6 }

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        (
            $salt or
            4 of ($h_*) or
            ( 2 of ($h_*) and ($rx or $rx2 or $fnv)))
}
