rule DragonsGate_TungstenCook_PayloadDLL
{
    meta:
        description = "Reflectively loaded native DLL from Tungsten Cook Setup. Five obfuscated exports build a GetTickCount-seeded value and probe the 'Tungsten Cook Setup Mutex' mutex, FindWindowW and an Uninstall DisplayVersion key. Strings are single-byte XOR (0xA7 module names, 0x5C API names) or UTF-16 XOR 0x3D1E."
        author = "Luke Acha"
        date = "2026-12-16"
        reference = "77727a64808f51cd689e6aad02dd1ebf36068b2dc34f7a0394de57a3ba73fd5b"

    strings:
        // kernel32.dll ^ 0xA7, user32.dll ^ 0xA7, advapi32.dll ^ 0xA7
        $m1 = { CC C2 D5 C9 C2 CB 94 95 89 C3 CB CB }
        $m2 = { D2 D4 C2 D5 94 95 89 C3 CB CB }
        $m3 = { C6 C3 D1 C6 D7 CE 94 95 89 C3 CB CB }
        // GetUserDefaultUILanguage ^ 0x5C ; CreateMutexW ^ 0x5C ; RegQueryValueExW ^ 0x5C
        $f1 = { 1B 39 28 09 2F 39 2E 18 39 3A 3D 29 30 28 09 15 10 3D 32 3B 29 3D 3B 39 }
        $f2 = { 1F 2E 39 3D 28 39 11 29 28 39 24 0B }
        $f3 = { 0E 39 3B 0D 29 39 2E 25 0A 3D 30 29 39 19 24 0B }
        // UTF-16 XOR 0x3D1E: 'DisplayVersion', mutex name prefix
        $w1 = { 5A 3D 77 3D 6D 3D 6E 3D 72 3D 7F 3D 67 3D 48 3D 7B 3D 6C 3D 6D 3D 77 3D 71 3D 70 3D }
        // GetTickCount LCG-ish mixer: xor 0xFAE0E3D1 ; imul 0x9E3779B1
        $mix = { 81 ?? D1 E3 E0 FA }
        $imul = { 69 ?? B1 79 37 9E }
        $exp = /_s[0-9a-z]{12}@0/ ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 400KB and
        (
            ( 2 of ($m*) and 2 of ($f*) ) or
            ( $w1 and 1 of ($m*) ) or
            ( #exp >= 3 and ($mix or $imul) )
        )
}
