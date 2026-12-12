rule DragonsGate_LFSR_Seed_Inline_BitWalker
{
    meta:
        description = "DragonsGate LFSR package/stage-2 decryptor (seed 0x95000000, taps bits 17/18) in the clear, OR the Free Pascal setup stub that carries it inside a rolling-XOR + LZSS compressed DLL"
        author = "Luke Acha"
        date = "2026-12-12"
        sample = "lnn_mem.x86.dll 802cf78870dc02d2a61d533afbfd841422e03baa0257d9c0ace1fd0857b27013 (sub_100098a0); 9a48b7bf7a4c44020417cf38c827c5a032bb1e76371b32c4568399229eb0686d; stub 1038174aefa68594e087c7a6c9b2e1fe318d124ee8e498ca22dac8536b8f66a6"
        note = "AI augmented analysis: Keystream is computed at run time. Branch 1: seed + tap shifts in clear code. Branch 2: older seed + 0x60000 mask. Branch 3: stub whose LFSR DLL is XOR/LZSS packed (decoder skeleton plus call-site pattern)"

    strings:
        $old_mask = { 81 (E3|E1|E2|E0|E5|E6|E7) 00 00 06 00 }
        $walk = { B? 00 00 00 95 [0-128] C1 ?? 12 [0-24] C1 ?? 11 }
        $walk_rev = { B? 00 00 00 95 [0-128] C1 ?? 11 [0-24] C1 ?? 12 }
        $walk_stack = { C7 (04 24 | 44 24 ?? | 45 ??) 00 00 00 95 [0-128] C1 ?? 12 [0-24] C1 ?? 11 }
        $old_seed = { C7 04 24 00 00 00 95 }

        $dec = { 8D ?? FF 85 ?? 7C ?? BE FF FF FF FF [0-2] 83 C6 01 0F B6 ?? 01 ?? 32 ?? 88 ?? 83 ?? 01 39 ?? 7F ?? }
        $call = { B8 ?? ?? ?? 00 B1 ?? BA ?? ?? ?? 00 }

    condition:
        uint16(0) == 0x5A4D and (
            $walk or $walk_rev or $walk_stack or
            ($old_seed and $old_mask) or
            ($dec and #call >= 2)
        )
}
