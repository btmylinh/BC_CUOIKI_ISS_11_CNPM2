/*
 * APIARY-M (M1+M2+M3) Automatic YARA Rule Set (DT135)
 * Source Dataset: oliveira_2019 | Generated UTC: 2026-11-29T12:30:59Z
 * Config Hash: 9ce1b2e4f15c | d_MIN = 2 | k_ratio = 0.8
 * Rules: Raw=3759 -> Final=261 (-93.06%)
 * M2 Softened=1535, DeltaPruned=232 | M3 ValPruned=5, SetCoverDropped=1963
 */


rule APIARYM_oliveira_2019_Lambda_d2_0001 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6076
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "11" ascii wide fullword
        $pos1 = "14" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "80" ascii wide fullword
        $pos4 = "87" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0002 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6076
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "11" ascii wide fullword
        $pos1 = "14" ascii wide fullword
        $pos2 = "159" ascii wide fullword
        $pos3 = "2" ascii wide fullword
        $pos4 = "80" ascii wide fullword
        $pos5 = "87" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0003 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4586
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "31" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "76" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0004 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 3869
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "225" ascii wide fullword
        $pos5 = "35" ascii wide fullword
        $pos6 = "60" ascii wide fullword
        $pos7 = "76" ascii wide fullword
        $neg0 = "142" ascii wide fullword
        $neg1 = "178" ascii wide fullword
        $neg2 = "65" ascii wide fullword
        $neg3 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0005 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3359
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "294" ascii wide fullword
        $pos3 = "56" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0006 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1977
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0007 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3239
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "294" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0008 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1695
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "15" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "29" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0009 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1706
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "25" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "89" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0010 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1702
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "25" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "89" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0011 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1684
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "198" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "29" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0012 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1616
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "159" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "225" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0013 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1116
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "123" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "187" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $neg0 = "158" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0014 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 950
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "298" ascii wide fullword
        $pos4 = "65" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "76" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0015 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 880
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "71" ascii wide fullword
        $pos4 = "76" ascii wide fullword
        $pos5 = "86" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0016 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1324
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "15" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0017 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1024
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "34" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0018 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 638
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "82" ascii wide fullword
        $neg0 = "260" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0019 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3035
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "199" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "31" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0020 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 882
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "34" ascii wide fullword
        $pos4 = "8" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0021 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1587
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "294" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0022 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 914
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "257" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $neg0 = "297" ascii wide fullword
        $neg1 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0023 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1045
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "114" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "89" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0024 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1058
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "114" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "262" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "71" ascii wide fullword
        $pos8 = "89" ascii wide fullword
    condition:
        8 of ($pos*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0025 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 1450
        val_precision = "0.9993"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "141" ascii wide fullword
        $pos3 = "158" ascii wide fullword
        $pos4 = "171" ascii wide fullword
        $pos5 = "172" ascii wide fullword
        $pos6 = "178" ascii wide fullword
        $pos7 = "194" ascii wide fullword
        $pos8 = "198" ascii wide fullword
        $pos9 = "209" ascii wide fullword
        $pos10 = "226" ascii wide fullword
        $pos11 = "228" ascii wide fullword
        $pos12 = "257" ascii wide fullword
        $pos13 = "260" ascii wide fullword
        $pos14 = "262" ascii wide fullword
        $pos15 = "274" ascii wide fullword
        $pos16 = "297" ascii wide fullword
        $pos17 = "40" ascii wide fullword
        $pos18 = "65" ascii wide fullword
        $pos19 = "8" ascii wide fullword
        $pos20 = "82" ascii wide fullword
        $pos21 = "86" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0026 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 381
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "264" ascii wide fullword
        $pos4 = "274" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "81" ascii wide fullword
        $neg0 = "141" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0027 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2292
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "11" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "178" ascii wide fullword
        $pos3 = "28" ascii wide fullword
        $pos4 = "31" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0028 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 548
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "228" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $neg0 = "171" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0029 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 286
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "199" ascii wide fullword
        $pos1 = "248" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "264" ascii wide fullword
        $pos4 = "31" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0030 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 636
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "172" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "264" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "306" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0031 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 386
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "198" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "262" ascii wide fullword
        $pos5 = "306" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0032 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2862
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "29" ascii wide fullword
        $pos5 = "31" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "71" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0033 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2725
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "76" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0034 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 227
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "14" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "248" ascii wide fullword
        $pos3 = "65" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "87" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0035 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 254
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "82" ascii wide fullword
        $pos3 = "95" ascii wide fullword
        $neg0 = "260" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0036 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 289
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "95" ascii wide fullword
        $neg0 = "260" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0037 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 660
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "144" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "194" ascii wide fullword
        $pos4 = "199" ascii wide fullword
        $pos5 = "271" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0038 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 1686
        val_precision = "0.9994"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "228" ascii wide fullword
        $pos7 = "25" ascii wide fullword
        $pos8 = "257" ascii wide fullword
        $pos9 = "260" ascii wide fullword
        $pos10 = "274" ascii wide fullword
        $pos11 = "286" ascii wide fullword
        $pos12 = "29" ascii wide fullword
        $pos13 = "65" ascii wide fullword
        $pos14 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0039 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 222
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "264" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "60" ascii wide fullword
        $pos7 = "71" ascii wide fullword
        $neg0 = "257" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0040 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 203
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "248" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "57" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0041 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2141
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "11" ascii wide fullword
        $pos1 = "178" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "28" ascii wide fullword
        $pos4 = "31" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0042 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 176
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "13" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "76" ascii wide fullword
        $pos4 = "80" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0043 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 3963
        val_precision = "0.9980"
        val_fp = 8
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "15" ascii wide fullword
        $pos3 = "158" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "198" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "25" ascii wide fullword
        $pos8 = "257" ascii wide fullword
        $pos9 = "260" ascii wide fullword
        $pos10 = "274" ascii wide fullword
        $pos11 = "286" ascii wide fullword
        $pos12 = "35" ascii wide fullword
        $pos13 = "60" ascii wide fullword
        $pos14 = "65" ascii wide fullword
        $pos15 = "81" ascii wide fullword
        $pos16 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0044 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 184
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "228" ascii wide fullword
        $pos1 = "286" ascii wide fullword
        $pos2 = "298" ascii wide fullword
        $pos3 = "39" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "93" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0045 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 167
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "257" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "298" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "93" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0046 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 481
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "291" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0047 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 271
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "212" ascii wide fullword
        $pos2 = "253" ascii wide fullword
        $pos3 = "71" ascii wide fullword
        $pos4 = "79" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0048 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2021
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $neg0 = "25" ascii wide fullword
        $neg1 = "257" ascii wide fullword
        $neg2 = "274" ascii wide fullword
        $neg3 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0049 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2805
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "294" ascii wide fullword
        $pos4 = "76" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0050 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 907
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "158" ascii wide fullword
        $pos2 = "16" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "82" ascii wide fullword
        $neg0 = "25" ascii wide fullword
        $neg1 = "257" ascii wide fullword
        $neg2 = "260" ascii wide fullword
        $neg3 = "297" ascii wide fullword
        $neg4 = "35" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0051 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 160
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "210" ascii wide fullword
        $pos2 = "245" ascii wide fullword
        $pos3 = "29" ascii wide fullword
        $pos4 = "31" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0052 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 755
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "298" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "60" ascii wide fullword
        $pos10 = "76" ascii wide fullword
        $pos11 = "81" ascii wide fullword
        $neg0 = "142" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0053 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 180
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "89" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0054 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 188
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "142" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "287" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0055 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 200
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "306" ascii wide fullword
        $pos2 = "57" ascii wide fullword
        $pos3 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0056 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 309
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "306" ascii wide fullword
        $pos4 = "76" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0057 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 104
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "114" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "20" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "257" ascii wide fullword
        $pos7 = "297" ascii wide fullword
        $pos8 = "71" ascii wide fullword
        $neg0 = "172" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0058 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 310
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "260" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $neg0 = "112" ascii wide fullword
        $neg1 = "25" ascii wide fullword
        $neg2 = "297" ascii wide fullword
        $neg3 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0059 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 237
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "212" ascii wide fullword
        $pos1 = "253" ascii wide fullword
        $pos2 = "294" ascii wide fullword
        $pos3 = "65" ascii wide fullword
        $pos4 = "79" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0060 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 101
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "140" ascii wide fullword
        $pos1 = "15" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "2" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "60" ascii wide fullword
        $pos7 = "65" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0061 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 154
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "199" ascii wide fullword
        $pos1 = "264" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $neg0 = "158" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0062 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 625
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "248" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0063 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 143
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "257" ascii wide fullword
        $neg2 = "274" ascii wide fullword
        $neg3 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0064 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 108
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "122" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "248" ascii wide fullword
        $pos5 = "34" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0065 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 344
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "156" ascii wide fullword
        $pos2 = "159" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "72" ascii wide fullword
        $pos5 = "89" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0066 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1079
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "198" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "235" ascii wide fullword
        $pos3 = "56" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "86" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0067 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 512
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "13" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0068 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 697
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "298" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0069 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 65
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "197" ascii wide fullword
        $pos3 = "222" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0070 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 100
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "165" ascii wide fullword
        $pos2 = "196" ascii wide fullword
        $pos3 = "210" ascii wide fullword
        $pos4 = "245" ascii wide fullword
        $pos5 = "31" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0071 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 782
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "141" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "256" ascii wide fullword
        $pos5 = "293" ascii wide fullword
        $pos6 = "35" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0072 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 72
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "298" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "82" ascii wide fullword
        $pos6 = "86" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0073 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 63
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "11" ascii wide fullword
        $pos2 = "112" ascii wide fullword
        $pos3 = "123" ascii wide fullword
        $pos4 = "248" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "86" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0074 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 611
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "248" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "99" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0075 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 67
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "114" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $neg0 = "172" ascii wide fullword
        $neg1 = "261" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0076 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 275
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "158" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "274" ascii wide fullword
        $pos5 = "298" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "76" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0077 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 202
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "147" ascii wide fullword
        $pos3 = "199" ascii wide fullword
        $pos4 = "264" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0078 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 144
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "248" ascii wide fullword
        $pos3 = "278" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0079 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 109
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "82" ascii wide fullword
        $neg0 = "187" ascii wide fullword
        $neg1 = "235" ascii wide fullword
        $neg2 = "260" ascii wide fullword
        $neg3 = "274" ascii wide fullword
        $neg4 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0080 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 95
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "123" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "35" ascii wide fullword
        $pos8 = "65" ascii wide fullword
        $neg0 = "158" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0081 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "140" ascii wide fullword
        $pos1 = "213" ascii wide fullword
        $pos2 = "248" ascii wide fullword
        $pos3 = "34" ascii wide fullword
        $pos4 = "89" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0082 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1329
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "56" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "86" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0083 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 56
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "113" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "263" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0084 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 56
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "113" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "263" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0085 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 138
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "127" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "31" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0086 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "257" ascii wide fullword
        $pos3 = "278" ascii wide fullword
        $pos4 = "70" ascii wide fullword
        $pos5 = "8" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0087 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 185
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "14" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "71" ascii wide fullword
        $pos3 = "8" ascii wide fullword
        $pos4 = "87" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0088 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 590
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "13" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "76" ascii wide fullword
        $pos6 = "93" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0089 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 128
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "93" ascii wide fullword
        $neg0 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0090 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 159
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "252" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0091 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 70
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "178" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "298" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0092 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "114" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $neg0 = "158" ascii wide fullword
        $neg1 = "172" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0093 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 85
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "82" ascii wide fullword
        $neg0 = "20" ascii wide fullword
        $neg1 = "228" ascii wide fullword
        $neg2 = "260" ascii wide fullword
        $neg3 = "274" ascii wide fullword
        $neg4 = "297" ascii wide fullword
        $neg5 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0094 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "291" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "39" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0095 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 94
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "81" ascii wide fullword
        $pos7 = "82" ascii wide fullword
        $neg0 = "2" ascii wide fullword
        $neg1 = "274" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0096 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 96
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "145" ascii wide fullword
        $pos3 = "225" ascii wide fullword
        $pos4 = "245" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0097 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 170
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0098 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 89
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "298" ascii wide fullword
        $pos5 = "35" ascii wide fullword
        $pos6 = "60" ascii wide fullword
        $pos7 = "76" ascii wide fullword
        $neg0 = "225" ascii wide fullword
        $neg1 = "228" ascii wide fullword
    condition:
        7 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0099 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 384
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "172" ascii wide fullword
        $pos1 = "183" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "199" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "222" ascii wide fullword
        $pos7 = "228" ascii wide fullword
        $pos8 = "252" ascii wide fullword
        $pos9 = "35" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "8" ascii wide fullword
        $neg0 = "280" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0100 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 262
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "159" ascii wide fullword
        $pos2 = "212" ascii wide fullword
        $pos3 = "253" ascii wide fullword
        $pos4 = "79" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0101 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 122
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "199" ascii wide fullword
        $pos1 = "252" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "39" ascii wide fullword
        $pos4 = "80" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0102 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 103
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "13" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "187" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "286" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "60" ascii wide fullword
        $neg0 = "81" ascii wide fullword
    condition:
        8 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0103 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2294
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "260" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "76" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0104 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 621
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "228" ascii wide fullword
        $pos1 = "271" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "34" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0105 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "31" ascii wide fullword
        $pos4 = "70" ascii wide fullword
        $pos5 = "86" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0106 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "60" ascii wide fullword
        $neg0 = "274" ascii wide fullword
        $neg1 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0107 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 608
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $neg0 = "171" ascii wide fullword
        $neg1 = "60" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0108 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 199
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "248" ascii wide fullword
        $pos3 = "264" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0109 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 67
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "306" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0110 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 118
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "232" ascii wide fullword
        $pos2 = "45" ascii wide fullword
        $pos3 = "80" ascii wide fullword
        $pos4 = "89" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0111 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 126
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "225" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "286" ascii wide fullword
        $pos8 = "298" ascii wide fullword
        $pos9 = "35" ascii wide fullword
        $pos10 = "60" ascii wide fullword
        $pos11 = "76" ascii wide fullword
        $pos12 = "81" ascii wide fullword
        $neg0 = "142" ascii wide fullword
        $neg1 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0112 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 68
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "262" ascii wide fullword
        $pos5 = "82" ascii wide fullword
        $neg0 = "158" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0113 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "2" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "260" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "286" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "56" ascii wide fullword
        $neg0 = "297" ascii wide fullword
        $neg1 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0114 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "257" ascii wide fullword
        $pos5 = "82" ascii wide fullword
        $neg0 = "194" ascii wide fullword
        $neg1 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0115 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 497
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "230" ascii wide fullword
        $pos3 = "29" ascii wide fullword
        $pos4 = "93" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0116 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 140
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "172" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "257" ascii wide fullword
        $neg2 = "274" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0117 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 647
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "286" ascii wide fullword
        $pos3 = "298" ascii wide fullword
        $pos4 = "65" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "80" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0118 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 48
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "13" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "187" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "274" ascii wide fullword
        $pos8 = "286" ascii wide fullword
        $pos9 = "35" ascii wide fullword
        $pos10 = "56" ascii wide fullword
        $pos11 = "60" ascii wide fullword
        $neg0 = "2" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0119 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 980
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "158" ascii wide fullword
        $pos2 = "16" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "82" ascii wide fullword
        $pos8 = "86" ascii wide fullword
        $neg0 = "25" ascii wide fullword
        $neg1 = "260" ascii wide fullword
        $neg2 = "35" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0120 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 127
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "35" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "76" ascii wide fullword
        $neg0 = "257" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0121 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 565
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "183" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "199" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "228" ascii wide fullword
        $pos8 = "252" ascii wide fullword
        $pos9 = "35" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "8" ascii wide fullword
        $neg0 = "127" ascii wide fullword
    condition:
        10 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0122 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 295
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "222" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "71" ascii wide fullword
        $pos4 = "72" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0123 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1785
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "128" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0124 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "135" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "286" ascii wide fullword
        $pos8 = "298" ascii wide fullword
        $pos9 = "65" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "99" ascii wide fullword
        $neg0 = "187" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0125 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "56" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $pos8 = "71" ascii wide fullword
        $pos9 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0126 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "171" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $neg0 = "158" ascii wide fullword
        $neg1 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0127 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "298" ascii wide fullword
        $pos3 = "31" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0128 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 487
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "257" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0129 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 417
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "225" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0130 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "171" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "172" ascii wide fullword
        $neg2 = "20" ascii wide fullword
        $neg3 = "208" ascii wide fullword
    condition:
        4 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0131 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 232
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "147" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0132 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 98
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "54" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0133 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 132
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "294" ascii wide fullword
        $neg0 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0134 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 563
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "8" ascii wide fullword
        $pos1 = "99" ascii wide fullword
        $neg0 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0135 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 69
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "256" ascii wide fullword
        $pos2 = "257" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "293" ascii wide fullword
        $pos5 = "35" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0136 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 81
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8889"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "194" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "225" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "56" ascii wide fullword
        $pos7 = "60" ascii wide fullword
        $pos8 = "71" ascii wide fullword
    condition:
        8 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0137 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "262" ascii wide fullword
        $neg0 = "117" ascii wide fullword
        $neg1 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0138 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 89
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0139 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "140" ascii wide fullword
        $pos2 = "144" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "2" ascii wide fullword
        $pos5 = "252" ascii wide fullword
        $pos6 = "81" ascii wide fullword
        $pos7 = "93" ascii wide fullword
        $neg0 = "194" ascii wide fullword
    condition:
        7 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0140 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 195
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $neg0 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0141 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 198
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "291" ascii wide fullword
        $pos3 = "71" ascii wide fullword
        $pos4 = "86" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0142 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1814
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "225" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "76" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0143 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 569
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "13" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "274" ascii wide fullword
        $pos5 = "34" ascii wide fullword
        $pos6 = "35" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0144 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 330
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "192" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "29" ascii wide fullword
        $pos5 = "89" ascii wide fullword
        $pos6 = "93" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0145 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 386
        val_precision = "0.9822"
        val_fp = 7
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "194" ascii wide fullword
        $pos5 = "198" ascii wide fullword
        $pos6 = "209" ascii wide fullword
        $pos7 = "226" ascii wide fullword
        $pos8 = "228" ascii wide fullword
        $pos9 = "257" ascii wide fullword
        $pos10 = "260" ascii wide fullword
        $pos11 = "262" ascii wide fullword
        $pos12 = "274" ascii wide fullword
        $pos13 = "278" ascii wide fullword
        $pos14 = "40" ascii wide fullword
        $pos15 = "65" ascii wide fullword
        $pos16 = "82" ascii wide fullword
        $pos17 = "86" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0146 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "278" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "257" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0147 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 142
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "159" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "248" ascii wide fullword
        $pos5 = "34" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0148 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 129
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "178" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "260" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0149 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2243
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "11" ascii wide fullword
        $pos2 = "230" ascii wide fullword
        $pos3 = "28" ascii wide fullword
        $pos4 = "80" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0150 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 447
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "306" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0151 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "128" ascii wide fullword
        $pos2 = "156" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "25" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0152 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 66
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "291" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0153 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 1908
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "80" ascii wide fullword
        $neg0 = "171" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0154 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 2283
        val_precision = "0.9900"
        val_fp = 23
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "141" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "225" ascii wide fullword
        $pos7 = "25" ascii wide fullword
        $pos8 = "257" ascii wide fullword
        $pos9 = "260" ascii wide fullword
        $pos10 = "274" ascii wide fullword
        $pos11 = "286" ascii wide fullword
        $pos12 = "35" ascii wide fullword
        $pos13 = "60" ascii wide fullword
        $pos14 = "65" ascii wide fullword
        $pos15 = "81" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0155 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "208" ascii wide fullword
        $neg0 = "117" ascii wide fullword
        $neg1 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0156 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 63
        val_precision = "0.9844"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "158" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "194" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "228" ascii wide fullword
        $pos6 = "257" ascii wide fullword
        $pos7 = "262" ascii wide fullword
        $pos8 = "274" ascii wide fullword
        $pos9 = "278" ascii wide fullword
        $pos10 = "70" ascii wide fullword
        $pos11 = "82" ascii wide fullword
        $pos12 = "86" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0157 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "140" ascii wide fullword
        $pos2 = "16" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "2" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "257" ascii wide fullword
        $pos7 = "286" ascii wide fullword
        $pos8 = "81" ascii wide fullword
        $pos9 = "82" ascii wide fullword
        $neg0 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0158 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 183
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "128" ascii wide fullword
        $pos2 = "141" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "306" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0159 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 111
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $neg0 = "228" ascii wide fullword
        $neg1 = "260" ascii wide fullword
        $neg2 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0160 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "140" ascii wide fullword
        $pos2 = "2" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $neg0 = "25" ascii wide fullword
        $neg1 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0161 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "262" ascii wide fullword
        $pos1 = "34" ascii wide fullword
        $neg0 = "158" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0162 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 29
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "172" ascii wide fullword
        $pos1 = "212" ascii wide fullword
        $pos2 = "213" ascii wide fullword
        $pos3 = "253" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0163 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 304
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "135" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "89" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0164 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 34
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "248" ascii wide fullword
        $pos7 = "31" ascii wide fullword
        $pos8 = "56" ascii wide fullword
        $pos9 = "65" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "89" ascii wide fullword
        $neg0 = "86" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0165 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 664
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "252" ascii wide fullword
        $pos4 = "271" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0166 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "144" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "287" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0167 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 29
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "264" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "70" ascii wide fullword
        $pos6 = "8" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0168 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 286
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "248" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "264" ascii wide fullword
        $pos4 = "76" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0169 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 68
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "71" ascii wide fullword
        $pos4 = "73" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0170 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "199" ascii wide fullword
        $pos3 = "264" ascii wide fullword
        $pos4 = "274" ascii wide fullword
        $pos5 = "35" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "93" ascii wide fullword
        $pos8 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0171 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "123" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "225" ascii wide fullword
        $pos7 = "293" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "65" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "76" ascii wide fullword
        $neg0 = "256" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0172 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "123" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "225" ascii wide fullword
        $pos7 = "35" ascii wide fullword
        $pos8 = "60" ascii wide fullword
        $pos9 = "65" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "76" ascii wide fullword
        $neg0 = "256" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0173 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 228
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "260" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "31" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "60" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "81" ascii wide fullword
        $neg0 = "141" ascii wide fullword
        $neg1 = "56" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0174 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 137
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "145" ascii wide fullword
        $pos2 = "166" ascii wide fullword
        $pos3 = "17" ascii wide fullword
        $pos4 = "22" ascii wide fullword
        $pos5 = "228" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0175 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 177
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "260" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "25" ascii wide fullword
        $neg2 = "65" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0176 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 40
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "210" ascii wide fullword
        $pos3 = "245" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "89" ascii wide fullword
        $pos6 = "99" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0177 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 56
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "133" ascii wide fullword
        $pos2 = "197" ascii wide fullword
        $pos3 = "222" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0178 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "0.9818"
        val_fp = 1
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "264" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "39" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "93" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0179 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 420
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "274" ascii wide fullword
        $pos5 = "31" ascii wide fullword
        $pos6 = "86" ascii wide fullword
        $neg0 = "171" ascii wide fullword
        $neg1 = "257" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0180 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 261
        val_precision = "0.9739"
        val_fp = 7
        d_min = 2
        k_ratio = "0.9130"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "114" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "141" ascii wide fullword
        $pos4 = "158" ascii wide fullword
        $pos5 = "171" ascii wide fullword
        $pos6 = "172" ascii wide fullword
        $pos7 = "194" ascii wide fullword
        $pos8 = "198" ascii wide fullword
        $pos9 = "20" ascii wide fullword
        $pos10 = "209" ascii wide fullword
        $pos11 = "226" ascii wide fullword
        $pos12 = "228" ascii wide fullword
        $pos13 = "260" ascii wide fullword
        $pos14 = "262" ascii wide fullword
        $pos15 = "274" ascii wide fullword
        $pos16 = "297" ascii wide fullword
        $pos17 = "40" ascii wide fullword
        $pos18 = "65" ascii wide fullword
        $pos19 = "70" ascii wide fullword
        $pos20 = "8" ascii wide fullword
        $pos21 = "82" ascii wide fullword
        $pos22 = "86" ascii wide fullword
    condition:
        21 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0181 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 83
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "15" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "261" ascii wide fullword
        $pos5 = "287" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0182 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 83
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "14" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "248" ascii wide fullword
        $pos5 = "87" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0183 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 72
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "144" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "294" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0184 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "20" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "262" ascii wide fullword
        $pos3 = "278" ascii wide fullword
        $pos4 = "294" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "95" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0185 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "144" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "248" ascii wide fullword
        $pos5 = "287" ascii wide fullword
        $pos6 = "72" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0186 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "194" ascii wide fullword
        $pos3 = "213" ascii wide fullword
        $pos4 = "225" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0187 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "8" ascii wide fullword
        $pos1 = "82" ascii wide fullword
        $neg0 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0188 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 213
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "95" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0189 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 254
        val_precision = "0.9961"
        val_fp = 1
        d_min = 2
        k_ratio = "0.8065"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "127" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "140" ascii wide fullword
        $pos4 = "144" ascii wide fullword
        $pos5 = "158" ascii wide fullword
        $pos6 = "171" ascii wide fullword
        $pos7 = "172" ascii wide fullword
        $pos8 = "183" ascii wide fullword
        $pos9 = "187" ascii wide fullword
        $pos10 = "194" ascii wide fullword
        $pos11 = "198" ascii wide fullword
        $pos12 = "199" ascii wide fullword
        $pos13 = "2" ascii wide fullword
        $pos14 = "208" ascii wide fullword
        $pos15 = "222" ascii wide fullword
        $pos16 = "228" ascii wide fullword
        $pos17 = "25" ascii wide fullword
        $pos18 = "252" ascii wide fullword
        $pos19 = "260" ascii wide fullword
        $pos20 = "264" ascii wide fullword
        $pos21 = "274" ascii wide fullword
        $pos22 = "280" ascii wide fullword
        $pos23 = "286" ascii wide fullword
        $pos24 = "297" ascii wide fullword
        $pos25 = "298" ascii wide fullword
        $pos26 = "35" ascii wide fullword
        $pos27 = "39" ascii wide fullword
        $pos28 = "71" ascii wide fullword
        $pos29 = "8" ascii wide fullword
        $pos30 = "81" ascii wide fullword
    condition:
        25 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0190 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "194" ascii wide fullword
        $pos5 = "54" ascii wide fullword
        $pos6 = "89" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0191 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 115
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "20" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $neg0 = "158" ascii wide fullword
        $neg1 = "264" ascii wide fullword
        $neg2 = "297" ascii wide fullword
        $neg3 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0192 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 44
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "171" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $neg0 = "172" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0193 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 212
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "158" ascii wide fullword
        $pos4 = "16" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "260" ascii wide fullword
        $pos7 = "262" ascii wide fullword
        $pos8 = "274" ascii wide fullword
        $pos9 = "65" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "72" ascii wide fullword
        $pos12 = "82" ascii wide fullword
        $pos13 = "86" ascii wide fullword
        $pos14 = "89" ascii wide fullword
        $neg0 = "141" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0194 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "225" ascii wide fullword
        $pos3 = "25" ascii wide fullword
        $pos4 = "271" ascii wide fullword
        $pos5 = "294" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0195 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "287" ascii wide fullword
        $pos5 = "93" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0196 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "140" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "225" ascii wide fullword
        $pos4 = "245" ascii wide fullword
        $pos5 = "291" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0197 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "144" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "20" ascii wide fullword
        $pos3 = "248" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $pos5 = "65" ascii wide fullword
        $pos6 = "87" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0198 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "142" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "25" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "72" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0199 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 26
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "144" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "252" ascii wide fullword
        $pos5 = "264" ascii wide fullword
        $pos6 = "271" ascii wide fullword
        $pos7 = "93" ascii wide fullword
        $neg0 = "194" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0200 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "128" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "226" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "40" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0201 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "10" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "178" ascii wide fullword
        $pos3 = "278" ascii wide fullword
        $pos4 = "298" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0202 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 73
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "228" ascii wide fullword
        $pos2 = "298" ascii wide fullword
        $pos3 = "31" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "99" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0203 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 30
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "127" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "248" ascii wide fullword
        $pos4 = "271" ascii wide fullword
        $pos5 = "56" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0204 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "122" ascii wide fullword
        $pos1 = "144" ascii wide fullword
        $pos2 = "271" ascii wide fullword
        $pos3 = "287" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "99" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0205 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 243
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "262" ascii wide fullword
        $pos4 = "56" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "89" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0206 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 857
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "198" ascii wide fullword
        $pos3 = "225" ascii wide fullword
        $pos4 = "76" ascii wide fullword
        $pos5 = "86" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0207 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 479
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "13" ascii wide fullword
        $pos2 = "135" ascii wide fullword
        $pos3 = "213" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0208 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 214
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "172" ascii wide fullword
        $pos1 = "178" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "274" ascii wide fullword
        $pos4 = "306" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0209 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 71
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "198" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $pos2 = "256" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "293" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0210 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 55
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "111" ascii wide fullword
        $pos2 = "13" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "71" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0211 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 79
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8182"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "225" ascii wide fullword
        $pos6 = "256" ascii wide fullword
        $pos7 = "293" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "60" ascii wide fullword
        $pos10 = "76" ascii wide fullword
        $neg0 = "142" ascii wide fullword
        $neg1 = "297" ascii wide fullword
    condition:
        9 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0212 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "20" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $neg0 = "187" ascii wide fullword
        $neg1 = "274" ascii wide fullword
        $neg2 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0213 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 250
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "60" ascii wide fullword
        $neg0 = "35" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0214 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 33
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "260" ascii wide fullword
        $pos4 = "65" ascii wide fullword
        $pos5 = "95" ascii wide fullword
        $neg0 = "274" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0215 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 322
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "135" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "297" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "71" ascii wide fullword
        $pos8 = "82" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0216 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "20" ascii wide fullword
        $neg0 = "117" ascii wide fullword
        $neg1 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0217 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 113
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "159" ascii wide fullword
        $pos2 = "45" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0218 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 116
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "194" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "31" ascii wide fullword
        $neg0 = "257" ascii wide fullword
        $neg1 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0219 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2243
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "11" ascii wide fullword
        $pos1 = "230" ascii wide fullword
        $pos2 = "28" ascii wide fullword
        $pos3 = "31" ascii wide fullword
        $pos4 = "35" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0220 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "103" ascii wide fullword
        $pos1 = "144" ascii wide fullword
        $pos2 = "222" ascii wide fullword
        $pos3 = "97" ascii wide fullword
        $pos4 = "99" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0221 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "178" ascii wide fullword
        $pos2 = "278" ascii wide fullword
        $pos3 = "80" ascii wide fullword
        $pos4 = "89" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0222 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 726
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "159" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "298" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $pos5 = "76" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0223 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 544
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "286" ascii wide fullword
        $neg0 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0224 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 542
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "199" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "93" ascii wide fullword
        $neg0 = "82" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0225 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 56
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "226" ascii wide fullword
        $pos4 = "60" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "89" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0226 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "86" ascii wide fullword
        $neg0 = "158" ascii wide fullword
        $neg1 = "260" ascii wide fullword
        $neg2 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0227 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "199" ascii wide fullword
        $neg0 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0228 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $neg0 = "141" ascii wide fullword
        $neg1 = "208" ascii wide fullword
        $neg2 = "257" ascii wide fullword
        $neg3 = "81" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0229 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "100" ascii wide fullword
        $pos1 = "25" ascii wide fullword
        $pos2 = "97" ascii wide fullword
        $pos3 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0230 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "228" ascii wide fullword
        $pos1 = "252" ascii wide fullword
        $pos2 = "285" ascii wide fullword
        $pos3 = "95" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0231 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 236
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "159" ascii wide fullword
        $pos1 = "212" ascii wide fullword
        $pos2 = "253" ascii wide fullword
        $pos3 = "56" ascii wide fullword
        $pos4 = "79" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0232 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 140
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "13" ascii wide fullword
        $pos2 = "198" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "287" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0233 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "140" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "2" ascii wide fullword
        $pos6 = "208" ascii wide fullword
        $pos7 = "274" ascii wide fullword
        $pos8 = "286" ascii wide fullword
        $pos9 = "35" ascii wide fullword
        $pos10 = "60" ascii wide fullword
        $pos11 = "71" ascii wide fullword
        $neg0 = "260" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0234 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 96
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "123" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "210" ascii wide fullword
        $pos3 = "228" ascii wide fullword
        $pos4 = "65" ascii wide fullword
        $pos5 = "87" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0235 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "156" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $neg0 = "257" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0236 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "198" ascii wide fullword
        $pos1 = "226" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "278" ascii wide fullword
        $pos4 = "297" ascii wide fullword
        $pos5 = "298" ascii wide fullword
        $pos6 = "40" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0237 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "228" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "35" ascii wide fullword
        $pos5 = "56" ascii wide fullword
        $pos6 = "82" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0238 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "221" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "71" ascii wide fullword
        $pos6 = "89" ascii wide fullword
        $pos7 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0239 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "260" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $neg0 = "35" ascii wide fullword
        $neg1 = "65" ascii wide fullword
        $neg2 = "93" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0240 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 171
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "117" ascii wide fullword
        $pos2 = "123" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "228" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $neg0 = "16" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0241 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "123" ascii wide fullword
        $pos2 = "16" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "192" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "262" ascii wide fullword
        $pos7 = "82" ascii wide fullword
        $pos8 = "95" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0242 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "260" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $pos7 = "99" ascii wide fullword
        $neg0 = "297" ascii wide fullword
        $neg1 = "86" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0243 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 706
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "158" ascii wide fullword
        $pos2 = "16" ascii wide fullword
        $pos3 = "172" ascii wide fullword
        $pos4 = "187" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "274" ascii wide fullword
        $pos7 = "82" ascii wide fullword
        $pos8 = "93" ascii wide fullword
        $neg0 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0244 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "141" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "194" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "257" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "56" ascii wide fullword
        $pos7 = "65" ascii wide fullword
        $pos8 = "71" ascii wide fullword
        $pos9 = "82" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0245 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "118" ascii wide fullword
        $pos1 = "16" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "271" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0246 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "158" ascii wide fullword
        $pos1 = "274" ascii wide fullword
        $neg0 = "117" ascii wide fullword
        $neg1 = "16" ascii wide fullword
        $neg2 = "86" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0247 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 64
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "177" ascii wide fullword
        $pos1 = "234" ascii wide fullword
        $pos2 = "252" ascii wide fullword
        $pos3 = "34" ascii wide fullword
        $pos4 = "71" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0248 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 126
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "108" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "35" ascii wide fullword
        $pos4 = "76" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0249 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "60" ascii wide fullword
        $pos3 = "81" ascii wide fullword
        $neg0 = "171" ascii wide fullword
        $neg1 = "208" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0250 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "171" ascii wide fullword
        $pos2 = "208" ascii wide fullword
        $pos3 = "47" ascii wide fullword
        $pos4 = "71" ascii wide fullword
        $neg0 = "297" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0251 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 14
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "187" ascii wide fullword
        $pos1 = "198" ascii wide fullword
        $pos2 = "283" ascii wide fullword
        $pos3 = "286" ascii wide fullword
        $pos4 = "40" ascii wide fullword
        $pos5 = "65" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0252 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "140" ascii wide fullword
        $pos1 = "187" ascii wide fullword
        $pos2 = "194" ascii wide fullword
        $pos3 = "271" ascii wide fullword
        $pos4 = "278" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "60" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Lambda_d2_0253 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "133" ascii wide fullword
        $pos1 = "140" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "31" ascii wide fullword
        $pos5 = "57" ascii wide fullword
        $pos6 = "71" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_oliveira_2019_Delta_d2_0254 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 70
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "112" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "198" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "294" ascii wide fullword
        $pos6 = "65" ascii wide fullword
        $neg0 = "16" ascii wide fullword
        $neg1 = "274" ascii wide fullword
    condition:
        6 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0255 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 103
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "208" ascii wide fullword
        $pos4 = "228" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "86" ascii wide fullword
        $neg0 = "171" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0256 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 17
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "158" ascii wide fullword
        $pos3 = "171" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "274" ascii wide fullword
        $pos6 = "71" ascii wide fullword
        $pos7 = "86" ascii wide fullword
        $neg0 = "141" ascii wide fullword
        $neg1 = "208" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0257 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "172" ascii wide fullword
        $pos2 = "187" ascii wide fullword
        $pos3 = "2" ascii wide fullword
        $pos4 = "208" ascii wide fullword
        $pos5 = "286" ascii wide fullword
        $pos6 = "35" ascii wide fullword
        $pos7 = "56" ascii wide fullword
        $pos8 = "60" ascii wide fullword
        $pos9 = "81" ascii wide fullword
        $neg0 = "158" ascii wide fullword
        $neg1 = "86" ascii wide fullword
    condition:
        9 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0258 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "171" ascii wide fullword
        $neg0 = "117" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0259 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.9167"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "117" ascii wide fullword
        $pos1 = "135" ascii wide fullword
        $pos2 = "172" ascii wide fullword
        $pos3 = "187" ascii wide fullword
        $pos4 = "198" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "286" ascii wide fullword
        $pos7 = "31" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "56" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "80" ascii wide fullword
        $neg0 = "86" ascii wide fullword
    condition:
        11 of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Delta_d2_0260 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 2721
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "111" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "140" ascii wide fullword
        $pos4 = "172" ascii wide fullword
        $pos5 = "208" ascii wide fullword
        $pos6 = "225" ascii wide fullword
        $pos7 = "298" ascii wide fullword
        $pos8 = "35" ascii wide fullword
        $pos9 = "60" ascii wide fullword
        $pos10 = "71" ascii wide fullword
        $pos11 = "76" ascii wide fullword
        $neg0 = "65" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_oliveira_2019_Gamma_d2_0261 {
    meta:
        source = "oliveira_2019"
        generated_utc = "2026-11-29T12:30:59Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Gamma"
        train_support = 292
        val_precision = "0.9359"
        val_fp = 20
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "9ce1b2e4f15c"
    strings:
        $pos0 = "106" ascii wide fullword
        $pos1 = "112" ascii wide fullword
        $pos2 = "117" ascii wide fullword
        $pos3 = "135" ascii wide fullword
        $pos4 = "141" ascii wide fullword
        $pos5 = "158" ascii wide fullword
        $pos6 = "171" ascii wide fullword
        $pos7 = "172" ascii wide fullword
        $pos8 = "187" ascii wide fullword
        $pos9 = "208" ascii wide fullword
        $pos10 = "25" ascii wide fullword
        $pos11 = "260" ascii wide fullword
        $pos12 = "274" ascii wide fullword
        $pos13 = "286" ascii wide fullword
        $pos14 = "297" ascii wide fullword
        $pos15 = "298" ascii wide fullword
        $pos16 = "65" ascii wide fullword
        $pos17 = "71" ascii wide fullword
        $pos18 = "86" ascii wide fullword
        $pos19 = "99" ascii wide fullword
    condition:
        all of ($pos*)
}
