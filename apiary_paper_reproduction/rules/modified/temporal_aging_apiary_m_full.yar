/*
 * APIARY-M (M1+M2+M3) Automatic YARA Rule Set (DT135)
 * Source Dataset: malwarebazaar_temporal | Generated UTC: 2026-11-29T12:32:10Z
 * Config Hash: b7eb978b66ef | d_MIN = 2 | k_ratio = 0.8
 * Rules: Raw=1028 -> Final=521 (-49.32%)
 * M2 Softened=203, DeltaPruned=5 | M3 ValPruned=0, SetCoverDropped=231
 */


rule APIARYM_malwarebazaar_temporal_Delta_d2_0001 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 216
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $neg0 = "SDDI_1" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0002 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 106
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0003 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 104
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Delta_d2_0004 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 71
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $neg0 = "SDBLK_1536" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0005 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 62
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0006 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_6144" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0007 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0008 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 51
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0009 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0010 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 57
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0011 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 46
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0012 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0013 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_987b9d7dc84d935c3675da82d40e06f2" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0014 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 52
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Delta_d2_0015 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDL1_5" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $neg0 = "IMP_1effed5fa3336dec58df1be2a93fda45" ascii wide fullword
        $neg1 = "IMP_232e77e86e7943e7d4aa52de76d1704b" ascii wide fullword
        $neg2 = "IMP_52c9a45a7de5e1a26e56baa5e8cd9502" ascii wide fullword
        $neg3 = "IMP_e94f6394998abd515e04ea8cd765b229" ascii wide fullword
        $neg4 = "SDBLK_1536" ascii wide fullword
        $neg5 = "SDBLK_6144" ascii wide fullword
        $neg6 = "SDDI_1" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0016 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_987fe31a9a4cd6eac4ce656a05c3724c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0017 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0018 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0019 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Delta_d2_0020 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 23
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDLO_2" ascii wide fullword
        $pos1 = "SDREP1_0" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $neg0 = "IMP_1438673c4b1b5696c777658ad76b5d13" ascii wide fullword
        $neg1 = "IMP_8e209bd01cb2d777aa02625489b4408f" ascii wide fullword
        $neg2 = "IMP_94639333ae00dda6683f19caeb721b39" ascii wide fullword
        $neg3 = "IMP_9e2831749f592cf3e3239504d6e63512" ascii wide fullword
        $neg4 = "IMP_f37e3d18bf2e781616059ac3cbe1300c" ascii wide fullword
        $neg5 = "SDDI_1" ascii wide fullword
        $neg6 = "SDENT1_10" ascii wide fullword
        $neg7 = "SDL1_5" ascii wide fullword
        $neg8 = "SDL1_6" ascii wide fullword
        $neg9 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Delta_d2_0021 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 78
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $neg0 = "SDBLK_1536" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0022 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0023 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c2c78f70fdf666880d3362a6470ad28e" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0024 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1059dec3a72d4c311e39c8fc33d5af98" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0025 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9a7ebf1a69de9b324d0d1f73a7d054a0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0026 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0027 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 65
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDREP1_1" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0028 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_105ae03f1aba4ec58fe62a246204a894" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0029 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 18
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_aa8f86d3a461e3bb5c2c345ae14ca631" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0030 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5c8ebc5c79771f3df92fa0887f513bd8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0031 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 42
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0032 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0033 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0034 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 47
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0035 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 45
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0036 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_6144" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0037 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_60cac63ce565dc8e9520aaf7ad1d9bd7" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0038 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 36
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0039 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_40306b615af659fc1f93cfb121cc38d9" ascii wide fullword
        $pos1 = "SDL2_5" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0040 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0041 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0042 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 29
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_927c37aff1985dca3a480112dcc5320c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0043 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f71b9cb9891e9cf4bae79d2b5aa115c6" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0044 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 39
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0045 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_6144" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0046 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 57
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0047 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0048 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0049 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_015974618e9105226f001019d35e62e5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0050 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0051 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0c8e7bcd452798b457f58e9bd0178322" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0052 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1143274c3ea7cc84e7f9011d1bbd4699" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0053 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0054 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_433637d5d88b1ab11a7e5bfc30abfe93" ascii wide fullword
        $pos1 = "SDL2_4" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0055 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b2deb6462ddc9e096b1ba263bc3b3e01" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0056 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0057 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0058 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b84fd50f2389cfd5bd83e2cf062986d1" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0059 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_835c0fbcc6459f6264f92edd519c6e5e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0060 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0061 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8cd22ebd14b1bac1bb8510734ba35fd4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0062 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_756d47e140fb5764b6e625ca5c18a2db" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0063 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d20e8b584b1e294911b88a699c987910" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0064 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6b11af918234585a966ca8fab046dc6c" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0065 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 50
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0066 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0067 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_90cf95ecd64949f490339642872dda87" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0068 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0069 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 31
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0070 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0071 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0072 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f51e8df6bd6c2af7857cce5930a68887" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0073 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 38
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0074 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0075 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0076 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0077 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c6da07369598089954b5912e6ef7be34" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0078 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0079 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 37
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Delta_d2_0080 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Delta"
        train_support = 61
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $neg0 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*) and not any of ($neg*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0081 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_184ce2699c59e05f9b52a89953417833" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0082 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_28570bd8351c62f6e0c8e6211e57a6e8" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0083 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b656f92de206b8b59854a6470b1a7176" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0084 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0085 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ada1574921758b94bdbbaf1a2bb072a7" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0086 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0087 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0088 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bf5a4aa99e5b160f8521cadd6bfe73b8" ascii wide fullword
        $pos1 = "SDRAT_2" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0089 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9a83a05f751d90a83ed0413e0d8eb676" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0090 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d6a8e0436f1920a9caa4b8885c9c24ad" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0091 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0092 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0093 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 19
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0b23b9ad9f12b8fc28e61bff35382e32" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0094 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ac25f5a88b067ef166efd1cbfb31ef12" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0095 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0096 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0097 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_04422b9f28d0390e2369bbd1aee3e144" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0098 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dd59c45fb572470d699874dadf648ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDU2_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0099 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDENT1_3" ascii wide fullword
        $pos1 = "SDLO_4" ascii wide fullword
        $pos2 = "SDU1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0100 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0101 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1839093d1fff859ea6647e5203f3ad35" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0102 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8735e6cad23590d9b5b60978db488a28" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0103 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 87
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0104 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 34
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0105 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0106 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0107 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_efc781a9dce988c8471cb46e84b69fd9" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0108 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_88962f6760ea005847fb88b87e8ce1fd" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0109 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0110 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 41
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f08242131de62ca6d7c4b2727b491b3d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0111 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 28
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b2c87e30ac29fd4e3024b6df9473add6" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0112 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0113 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_829da329ce140d873b4a8bde2cbfaa7e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0114 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0115 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6f669e0f30d9c1149a0ac23bd6f297af" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0116 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0117 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0118 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0119 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_eac14a3b805ec7ce3f4759f2fcfb40c4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0120 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7b6dd4245c054681d7b6b1f9b76fe984" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0121 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0122 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_15081110ac0a120f7656efe9b2f4b243" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0123 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f51a2b1d534f84b14dcb86c49bdc57b0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0124 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5b55e97b0e6015b0b9984375f99c4b57" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0125 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9dda1a1d1f8a1d13ae0297b47046b26e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0126 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0127 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7c2c71dfce9a27650634dc8b1ca03bf0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0128 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0129 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_536e9ff534cd2465d5ed4c3f5c6dd4e3" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0130 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0131 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0132 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_44be8f724b02edba07fcdf4699de6c3f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0133 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2f1bd18996751381945704931ace5332" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0134 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2f58585fc731a3646ea640dd58abbda7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0135 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_987b9d7dc84d935c3675da82d40e06f2" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0136 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8750"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_760f97bda2e3647bcf8ba142002a4542" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU2_5" ascii wide fullword
    condition:
        7 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0137 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e140a623d7146bf12857928255944bfc" ascii wide fullword
        $pos1 = "SDU2_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0138 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d97b710a90a979a9ba1fac5e1ea6c332" ascii wide fullword
        $pos1 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0139 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5ad3b93adc2f9b7a31e634988c069f77" ascii wide fullword
        $pos1 = "SDL2_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0140 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDU1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0141 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0142 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDU1_5" ascii wide fullword
        $pos2 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0143 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0db5122541c535013699ed54854d9680" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0144 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a587116cc4241097b364fa915d1c4c46" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0145 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_996fe7decbf39b8813e0892e829e72ad" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0146 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL2_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0147 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL2_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0148 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4fa27ad98716b4898b1b45c71378e3ca" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0149 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_59832a6aab471d59f82d132ce4543b1a" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0150 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDENT1_7" ascii wide fullword
        $pos1 = "SDL2_5" ascii wide fullword
        $pos2 = "SDU2_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0151 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8735e6cad23590d9b5b60978db488a28" ascii wide fullword
        $pos1 = "SDENT1_7" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0152 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDU1_2" ascii wide fullword
        $pos2 = "SDU2_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0153 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9884160a03cb40bb136a44e254cf62b9" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0154 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1ea9f0326cf512ac0eb7dd4bc1a00a19" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0155 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c6245913beba052525a6c0ed94e44ff0" ascii wide fullword
        $pos1 = "SDREP1_0" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0156 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6e7f9a29f2c85394521a08b9f31f6275" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0157 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_7" ascii wide fullword
        $pos2 = "SDUP_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0158 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_02bc376d1ae63a2fef892492d891a666" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0159 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 43
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0160 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 32
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0161 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0162 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 21
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0163 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0164 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0165 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0166 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0167 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0168 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0169 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0170 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0171 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_05b026849014b931c7680bfbc822c50f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0172 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c8c95a8437da5797cf192c4cf27b186f" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0173 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4c30bc6e69598a9e79d9571eedd41ffa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0174 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a80cd992960ca4e7ba926088f846b1f3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0175 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3dbf6c2cd2886e109ef90dcce86638b7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0176 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c458ff2d515beb8f44158cd3636a7400" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0177 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4f055c6d104f67955b2fc107928fe0dc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0178 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e8ef47e85c79ee608837cc415c05c43b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0179 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b43594f7ea2ee4057e02592951652a1a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0180 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_beaacbfb25deb5ebf86a642b447950fa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0181 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_02a1aec9e3acabd2f78bd3043860534a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0182 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0fa5606247936d802dca1a533acf0cc1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0183 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a15732efc710240ffc55c41aba98990b" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0184 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_199c3b2f92d728912bb206ea499d43f1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0185 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_184ce2699c59e05f9b52a89953417833" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0186 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d2fcd202df30bead5804bbe06862f7e3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0187 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_393b8b540f5ff5e8a3da7e868e94fa1b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0188 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_06ee63a1ba5683d63b0a231242cd396d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0189 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a1ffb2dee3f2bd7fa6ea833c618895d8" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0190 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7be4c98eebb39d282cdffc1cea8fb470" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0191 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2727f1bbd099fb2b359b7df625ad4dd0" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0192 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_98189c14e1871bc2ccfbcafe95194ea3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0193 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_03ae0108c7455c49c94d2d60afa1e57a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0194 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6509b7ced28f1081ff30147e8f487b9e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0195 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5a579c3019a558aa324af2f0bda550e5" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0196 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1d674eba90f72ef362ed35e1cb122cae" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0197 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_aaaa8913c89c8aa4a5d93f06853894da" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0198 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b4c7cb5077bfbbf4ce55907dcd0ddc65" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0199 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_23399c21b0aa604a8aa13da9702198d1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0200 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_536594a38d77bbdd59a12634f65863be" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0201 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_070ff6afd87a229a728220c23b97b8ce" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0202 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a5d8d3bddce161fe65c4f476bd18c6da" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0203 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_6144" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDRAT_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0204 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0205 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_792815bf8db83c1649d8a1ce3f626475" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0206 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_fcf1390e9ce472c7270447fc5c61a0c1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0207 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ad9f6c8b0f38d755f66fb877c364f60e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0208 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dc25ee78e2ef4d36faa0badf1e7461c9" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0209 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_21d171d8652b011644031de33568cbcf" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0210 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f21b9f4ed04fb68076e88d1363ed51e4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0211 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b9983337585a5531070ddcc78e55fc2d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0212 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1809fec2059dccb23891231e67cccfd1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0213 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_48363177332cef840c51cef50a86516c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0214 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c900f0b45b7574481cc6a21428393566" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0215 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f3365777c64be56b4998dc4b02b58f1e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0216 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4563c74acbd357d386b177e402b96ce4" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0217 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9e9b9dc9a1d7fc9680151ec542607c93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0218 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3377bca5166dd43d5ed449b0db6f1ea4" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0219 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d9015199fc550f4d12cfbd6fab74e595" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0220 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d8c52655a835ecb2c6fea489c7c7674b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0221 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL2_0" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0222 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_995d859dc5c5cdfbe9d72008a77e5890" ascii wide fullword
        $pos1 = "SDRAT_2" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0223 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d123a69e1a76a1d4c228975990208112" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0224 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_edc5bede1d4d23eae237013f09324b61" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0225 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_125adc129c50285a2cd4524417d3fdd8" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDU1_3" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0226 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a8500bf410804986a14447eb1494c61a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0227 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1e6c964d8ff7538cc0a7091b2fbe639b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0228 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b9f8de16582cbde137fb46ff67f27488" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0229 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c48c98d8d11cf51c73b194502a508be7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0230 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f08242131de62ca6d7c4b2727b491b3d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDU2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0231 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b193e4975b360aaa9ff34a6f93823ae8" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0232 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a75fbf174f418163882037d6ea99f755" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0233 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cd97bd977cef263c697f451ae2c47380" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0234 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_066d4e2c6288c042d958ddc93cfa07f1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0235 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6eb736b73a786957562fd323f3abbe25" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0236 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6d30b16906b169ea050d0261b3a84269" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0237 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bd6c087e94180526f5f9f8579d4f2ad4" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0238 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1e2520b7ae560c4e9fbb840bba3be2db" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0239 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1839093d1fff859ea6647e5203f3ad35" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0240 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_98223af1f2fdb26acc2c5722544be4e4" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0241 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1dade26821d2cc0972ba73d646a294bf" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0242 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_785da9c54c1d786e59e79db4a3337c6b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0243 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f26dad9f8445297eee4d3315e0e818a0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0244 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b76f0b3eaf26378c9ebe4f7c204e953c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0245 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bf309f28e2e75a572eb2f2244be62b26" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0246 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2aeb9a64efb2540095ff8294e9d67f11" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0247 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_29b61e5a552b3a9bc00953de1c93be41" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0248 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ab689c0d1f75e48b73fba4fa3112f578" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0249 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_51c0c13d7e58e223d3a0675a306ee29d" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0250 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_98f67c550a7da65513e63ffd998f6b2e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0251 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5002e9b875baf28d02e9d97d5ed6b2a7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0252 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0253 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_01b33103124fc9184c622a68adc0db2c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0254 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2f4e6a9c8ec2d84a54182c7b9fa1cc58" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0255 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8b512f0a0b2cd54ff600ee8ace8b2bd0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0256 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ff81011ab3449dee85df51db7b508091" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0257 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e7de1a10ece3ac9cb12c5c2fb0c2137e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0258 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e29976161a141f5f92fe5bca09916305" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0259 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "SDBLK_12288" ascii wide fullword
        $pos1 = "SDENT1_7" ascii wide fullword
        $pos2 = "SDU1_2" ascii wide fullword
        $pos3 = "SDU2_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0260 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3abe302b6d9a1256e6a915429af4ffd2" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0261 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7ed0d71376e55d58ab36dc7d3ffda898" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0262 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_19880b8bd511fabdc69b9d7ebd58f275" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0263 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_00ec575575de41d0435d66fe37ebf010" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0264 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0265 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a4a6d285c99bdb73e593491b15a4c14c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0266 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_73d189c842cb51c1f0d99b6e94ba6f52" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0267 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0268 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cda48ebb1fe57d9b31da3a94fc154bf3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0269 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5b1aff3fca1c9b0f312fa66041b0a4f9" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0270 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bb8b51bfd9f71c7452726205f579a090" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0271 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_21371b611d91188d602926b15db6bd48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0272 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2339ac77bf9371500ebbf86df3a10d43" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0273 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bb9dc484d891a7cf70c5c51b76b5d7db" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0274 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b8f2495c35890d001b17b1171df8eea9" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0275 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 54
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0276 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 20
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_aa60e70795d973723830cf7229b55a64" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0277 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 16
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6a50fba0b2beed26e23e37e0922bd3df" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0278 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 13
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f86dec4a80961955a89e7ed62046cc0e" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0279 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c0eaca862e71892f0b09074d92f8955f" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0280 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_beddc31176fbd42897a58cb208f48486" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0281 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_be971270bdc2a8fd4ff1ab41bb993dd1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0282 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6d1f2b41411eacafcf447fc002d8cb00" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0283 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f14eb02bc6e4e96d4b116ed67da9e223" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0284 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7b0e053182fb56cf2c0e8d312e987242" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        4 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0285 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 22
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0286 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0287 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0288 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0289 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0290 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0291 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0292 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b656f92de206b8b59854a6470b1a7176" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0293 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2b5ce16e4cb14ee44f44171f7017d77d" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0294 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f047433b6801f05d5cecf64cc2697b4a" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0295 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_93077615cbc1ffef02032c7d06e83e31" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0296 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_be42d6107072948690efe619381545f8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0297 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3c58d4918f6b897256f3da75e91f6410" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0298 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b01701a043b8dd99f26d6147c306f166" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0299 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7ac3cea3e2273aae4c7977ff28cf12d8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0300 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_37aa942fe6ff96ed9a342004bec8868f" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0301 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2fc0e1cc88342b123de53b0a7e3159ca" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0302 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1e6b456eed015cc8476b38993407e4c5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0303 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_abdccaeba6424aa8679cc5336ba0ba47" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0304 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0305 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_82c23e1ee79c35a4b779a3040d232a07" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0306 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_db11bdf35756610e62937e93f513cb1b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0307 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0308 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0309 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_39a613f0d59cc3ef3bbadfe701521e7c" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0310 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_abf5478f4389a6eaed55e5500b601300" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0311 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d6ebb38fec25832d438423d4037579e8" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0312 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_afb6e2731c11cfa7cf1be52bdb3d0177" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0313 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a0d9885ef997d1becff4b3d675dbd131" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0314 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a58452980f47253c6c85d2302c371765" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0315 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0316 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2715a19d1d4a50604e0ace50d5e16153" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0317 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cb5482a0fad978688db5ffd0e59e43ac" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0318 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_281390d21b787569ccc2303fd6dad5ce" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0319 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b84fd50f2389cfd5bd83e2cf062986d1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0320 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d2cb8c6990325bd3ed0846715a3f2133" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0321 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_43e5d7f630d7b07f03bf2c008cf04285" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0322 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c8a1182b55abcee435b2b4653b21c9e7" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0323 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ea4e67a31ace1a72683a99b80cf37830" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0324 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e1b9538cb66d7213d7937a77000964f6" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0325 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0326 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_32122f333e5389674e4bc7e05959e542" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0327 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a2293d617a2d42d810e0f0af44350ce7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0328 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b89f3af6e8726c625cba8a18b46cbaf3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0329 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dc195339b27b4fd5a57110edcd4091c0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0330 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_55ad605eca715f8b898cdab75b98ba54" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0331 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a7b457d95a61ac70fd2b86bfae649b5a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0332 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dd8144b08ab80db33cdc6fa6c39db0a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0333 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_514c554c4eccf8b5d18d8453867113c6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0334 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3e040a184666b793e8b84904205dc569" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0335 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9a4fc332982336bed32e6b1dc80be347" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0336 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cd8ebea09892dc08987d62be19403754" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0337 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d4755b9a9aec93c05c955ca11140bdc5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0338 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_709bff5b052da35274d637706fb01b1d" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0339 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f4d2f65566a93075f8824e97bf321580" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0340 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0341 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_427d9adcbfac8be53d865e8dcb0bdd6f" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0342 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d86e96cd523f0d88359af350afd73632" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0343 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1377899061d87da1401740a3473f3eb7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0344 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_004aa8289c646ab1dec1a15d73702140" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0345 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9bc2d597fd7126e41426db0472ea1363" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0346 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3a7d8752e3d4e978a9fe1fcd2ce3b6a7" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0347 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bcdcde9a8dd5ae0f93f0322efa1dbf4b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDREP1_1" ascii wide fullword
        $pos3 = "SDU2_5" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0348 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_07b1ef3258ebab64b9ed2d10baa12dbc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0349 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a7a46e8048e804699368d22fff8c2cfd" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0350 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b47acdd06058eb2b40676c02c89210fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0351 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_24044a6c22361686766e82401ef4912e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0352 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f26be34d80d272fbd2608db39d5c8add" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0353 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_29b61e5a552b3a9bc00953de1c93be41" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0354 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cac5a64898b0212b3f734c238c40eabf" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0355 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c764953e181ce077d1a829deede82759" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDU1_3" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0356 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bba32367279942df914c42050a9be388" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0357 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3d084c6e7e52ce6272ebd1b27b1d12b0" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0358 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_696649fc14aa349944c0462e6b1bdb06" ascii wide fullword
        $pos1 = "SDLO_2" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0359 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2ddf2fd03809d79498e3dc5566a15b66" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0360 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3341a6887f004e4fc82a0c3b0aa46fde" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0361 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0b393356443baf4ee46c796661de1099" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0362 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e72f606dd0982c47d40a1b2d2827cdc0" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0363 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_896bd4c3b553275a07449e8e12ceb759" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDRAT_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0364 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0365 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ea7e7da6c1f6e279d3565356bfca5fba" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0366 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e660360e9b49d39062886798924e4f6b" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0367 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0309f345269cd9af3b42f8f4aa807e76" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0368 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0369 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a1987c4dfef703391c65547d45eb7acc" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0370 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ac95dacb2904d888e6ef077884b26ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0371 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1227b8a7d56af7228436b4d89f285cf5" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0372 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7848011b763d00cd02658995847dd30b" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0373 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0af6cbe68a12de6353b72b2b65dac90a" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0374 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_451d5edd90f05ed2ffedbb8a3f034cb5" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0375 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_230733e9038957851cf6095ba1fe375e" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0376 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8fec1822a77f67d0edd5b706c96f40bc" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0377 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f206bf4934412e0139dfd76edfc7dab0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0378 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5396cb3c2c0a90a20f01488724a0b793" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0379 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1329a392a27bb099e5f0069fb4bf5f7f" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0380 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ccd971500e6b6446ec4def65a9719b08" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0381 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b0b6736b23a4c40d8083fa0336038a2a" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0382 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_372dad7e771f409df9ab1b912548c291" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0383 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 27
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0384 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 25
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0385 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_afd7f49f71a4c196b8327a3d6c1e7f8d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0386 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 15
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0387 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 12
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7eae418c7423834ffc3d79b4300bd6fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0388 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 11
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f676a6dd45b5ae6676515f12cfc14321" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0389 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f1887203a95e61739aae241d38b89790" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0390 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c2834dfcad608f499017c8d3dd7c3317" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0391 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_13909e13bc7a3ef67a55b96a4b540893" ascii wide fullword
        $pos1 = "SDL1_7" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0392 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4dbb8565a3af7ad0eaed683cddb0f9e1" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0393 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4a555e252797bcf068cb98bff0858ddc" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0394 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8effd33c0c7d3209e4d0dde05803b13b" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0395 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_474031ee85b355592e6b4f7d7327e399" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0396 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_845a1bb67fa3303ba412d6dfeda4e56e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDREP1_0" ascii wide fullword
        $pos3 = "SDU1_5" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0397 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_756fdea446bc618b4804509775306c0d" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0398 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7f17bee5c6b681d4f6afdf362cb13b3c" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0399 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0b36fc85e0cb5e337c80982db5210969" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0400 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_56df82d623df1ba592f3c62b76900b3b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0401 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8333"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_27cc659f48d1bc794e44d6d20254598c" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        5 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0402 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0403 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0404 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0405 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0406 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0411b57bfa8ac6bc37c1d30ae226fbce" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0407 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0408 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_aa2b44cc0a62e2d8317e273766b344a0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0409 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_57ec1f7687d6ffa2ba87cf4cc7340481" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0410 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_82ece47a5449a05b5739e98f2d71ff9e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0411 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d1d2d6ec47a47c4ac19557affe352874" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0412 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4a7467875006881ac9a54f27b816f3ac" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0413 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a5bdbc5ebc2d3acc030fbc71b2b2facb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0414 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5e484f9442f15854595f6aaa99282a6b" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0415 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0416 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0417 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0418 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0419 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0331ca1875ee1266bf09953125b712b1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0420 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_386a45e4444d2c3e447c1c36bbdb80e7" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0421 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_199c3b2f92d728912bb206ea499d43f1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0422 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f5f9584a0fdeb7fc8c432737f79cf58f" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0423 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d018da091368ddf894984e8df4922b17" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0424 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_756d47e140fb5764b6e625ca5c18a2db" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0425 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ea4e67a31ace1a72683a99b80cf37830" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0426 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_526fe4b73ae0b7c8133f48c9bbea9505" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0427 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_fe65a1f7486a2b7fbd4091fc108e3b31" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_0" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0428 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0429 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0430 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_27ca6f1b27f540e38f487efce4782e42" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0431 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9f6e89a1c9887d95e8374b4cda8a71c7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0432 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5c06a288f07d43206aca52d5d94444b2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0433 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_22ef4b1ac8bdd15121c07aa13ab8e94f" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0434 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_822ae775303d14fd9c529b33f0deaf77" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0435 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_fcb54e41e8df228eeaa37df1acecde64" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0436 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_97510e08b27860260a6b4085182271af" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0437 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_29340e6ca7cc3b9eb89af4981d5214eb" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0438 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0439 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1059dec3a72d4c311e39c8fc33d5af98" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0440 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4afe698a4ff3f157978858a4a5de1db8" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0441 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a448374f8b67c586a912b8de4f455476" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0442 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b2491f91b932b5e67844520efb025825" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0443 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dd9df9b9e52b22adb197dae219c6a26b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0444 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0445 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_52987b0c9bc1f8d9cfa410ece3fade70" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0446 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ad5c5b0f3e2e211c551f3b5059e614d7" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0447 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0448 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5796cf86aaf7e083b78110d975fef31a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0449 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_73f2e145d0122febd498c144642f6a32" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0450 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0eea09a1e1f24476d6bbc4ac058a4f55" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0451 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dfe71ea3b85a666eef05134056ae9d05" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0452 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_1a505af1bfd6237bdbe27888149aa03a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0453 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0454 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f6ee633166e72a1d10f4f54440093ac0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0455 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_584ceb8acb3c1b271ac0b8bfc30b61d1" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0456 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ab0bbfdfcac78131b0b4411b3153084b" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0457 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e296ff2a0938b69c6825cf1ff91a1ebb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0458 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5258e65ea568c264cf3e536d81339bf5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0459 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_fdb040766d241b18637c17cd8a88d322" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0460 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2ca9b2784e228d8f4506632b2b5c62ed" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0461 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_2febb545b22fc82c1d531de3fa84859f" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU1_3" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0462 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a4f2eb6f530f70bf0bd87392bfbcd7f1" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0463 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5231d45d27faab064697cd89d612e981" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0464 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_da4d9e635f7f54701e49245bae5e7151" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0465 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_208d42a9b248c38bd314a7688d20d4a3" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0466 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_51a1d638436da72d7fa5fb524e02d427" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0467 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a79883bc740f2c520976af45297a075c" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0468 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f171bb6c6f6b1d6d32649a265a2ed44a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0469 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_38ce81b037c7295bf9579168a316eddc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0470 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_58402b8979a3d8374f0d15065f5fe79d" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0471 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_213d96de9d9d571c94c2ef33b9682892" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0472 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_62f628538e3c61be2e3186663f4b6cfe" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0473 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6ff4661f5ac7277e97a6aebb3747ee16" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0474 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5aefb555da349593a2c4f6f3ef54f8a7" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0475 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5d842fb7215bce40485e598d67956fa7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0476 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_e867c507f4728897d9e273f6db324e5a" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0477 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a90cc1b6f902761feb40477393138296" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0478 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_763e9e576ac4f8f5d8c94582bd0a0f4a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0479 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b26046a9f4930e3c998e03b26f7bab74" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0480 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDL1_8" ascii wide fullword
        $pos2 = "SDL2_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0481 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_21829bcb83e2224c2104cf7cefe96c53" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0482 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0c473655039a754e9f814d9a583e5330" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0483 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_8cb869f42d9744fa3286b04b1d083ca7" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0484 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_0f907acfe861920cd55775c62f670cb2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0485 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_bf5a4aa99e5b160f8521cadd6bfe73b8" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0486 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ad776f537988b97c36b2101a62f689be" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0487 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d2106a117e30ea0e996648afbed2d7e6" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0488 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_3681be0c4196dc1f0159e8326f6ce58b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0489 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f815858bb8146375fb6d659cf6f7de7c" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0490 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_d189d43af23bbb5425431a74f9f591c2" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0491 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_cde9adcbea0243fbc6ee703199b5c401" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0492 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_74b0d004a012cef41e106f80a1b919df" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDREP1_1" ascii wide fullword
        $pos4 = "SDU2_5" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0493 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4ad6ea9109374df36a6d8f85efee20c2" ascii wide fullword
        $pos1 = "SDL1_6" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0494 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7c2a86f67338210064828993e7f36870" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0495 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_dfe9e05899b669639a906e7d324950b3" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0496 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_24a8ecd73626ea109270e4a29851c3b1" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0497 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b10948bc36a0f045614938a47880ba90" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0498 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 10
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_6c1722e35f84eec8d4603956edc22054" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0499 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f90a14dd2332ff9643765af2c5693f58" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0500 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_300c10a50c3de5414c631eda8f77fc0f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_1" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0501 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_140966036910a5f510e2a5a7cba50e06" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0502 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f2e0b7b9a08bd8dcaf133d9278ecdb47" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU1_3" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0503 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f659b493cd16246e9de665422422669b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0504 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDL1_5" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDUP_1" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0505 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_f4639a0b3116c2cfc71144b88a929cfd" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0506 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b443b975071663f03bbca175e6665796" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0507 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "0.8571"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
    condition:
        6 of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0508 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9ee4ed01bfe13d806c541c96307484aa" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL2_4" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0509 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_adea4567f5582afbf946cc655aab4617" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0510 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_94b3f8fbaa59986ab6681159cf1d9467" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0511 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ac352ca741272e8f62ddd67e418f3cf3" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0512 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_9a4eaae04a75e7d62db28fb1c73d7b70" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0513 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_7bd352e5e4b886e4f8d399d4784c4e72" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0514 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_a9640ad456aa6f6fa348957c2d652787" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0515 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_4eb4448173bfaf01701e02a7966abda0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDLO_2" ascii wide fullword
        $pos3 = "SDRAT_2" ascii wide fullword
        $pos4 = "SDREP1_0" ascii wide fullword
        $pos5 = "SDU2_5" ascii wide fullword
        $pos6 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0516 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_b9a828eedab63fed364da587e7a28d45" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0517 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_eae719b7384e30dfa50a17f56fc10efb" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0518 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ef3fd1c1a81435e51fcc42212e25d2ec" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0519 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ff63dc9c65eb25911a9bc535c8f06ad0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_0" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0520 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_ea6c26ee328343a3e92009b0fbbc8e7a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDLO_2" ascii wide fullword
        $pos4 = "SDRAT_2" ascii wide fullword
        $pos5 = "SDREP1_1" ascii wide fullword
        $pos6 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0521 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:32:10Z"
        model_version = "APIARY-M (M1+M2+M3)"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "b7eb978b66ef"
    strings:
        $pos0 = "IMP_5623df6c548fad12f71d235627729e47" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
    condition:
        all of ($pos*)
}
