/*
 * APIARY-Baseline Automatic YARA Rule Set (DT135)
 * Source Dataset: malwarebazaar_temporal | Generated UTC: 2026-11-29T12:31:58Z
 * Config Hash: c9cd72b4f2d7 | d_MIN = 2 | k_ratio = 0.85
 * Rules: Raw=1058 -> Final=1046 (-1.13%)
 * M2 Softened=0, DeltaPruned=0 | M3 ValPruned=0, SetCoverDropped=0
 */


rule APIARYM_malwarebazaar_temporal_Lambda_d2_0001 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0002 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0003 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0004 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9ee4ed01bfe13d806c541c96307484aa" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0005 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0006 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_05b026849014b931c7680bfbc822c50f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0007 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2b5ce16e4cb14ee44f44171f7017d77d" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0008 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0009 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f047433b6801f05d5cecf64cc2697b4a" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0010 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0011 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7c2c71dfce9a27650634dc8b1ca03bf0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0012 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_adea4567f5582afbf946cc655aab4617" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0013 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0014 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0411b57bfa8ac6bc37c1d30ae226fbce" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0015 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0016 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0017 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_94b3f8fbaa59986ab6681159cf1d9467" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0018 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_226840561775b99befbf510bf424651d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0019 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0020 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_30625d671f2d3abf2a3e2df54581f47b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0021 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_93077615cbc1ffef02032c7d06e83e31" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0022 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0023 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ebfe1b80a2b16c891f090e59c5d49378" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0024 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0025 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0026 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_be42d6107072948690efe619381545f8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_1" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0027 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3c58d4918f6b897256f3da75e91f6410" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0028 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0029 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0030 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c8c95a8437da5797cf192c4cf27b186f" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0031 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7e7469bf17b9fb883eded4ceca68acb1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0032 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_845a1bb67fa3303ba412d6dfeda4e56e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0033 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0034 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0035 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ac352ca741272e8f62ddd67e418f3cf3" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0036 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_105ae03f1aba4ec58fe62a246204a894" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0037 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ac5d83ba961c1bf27015892d9c8d9025" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0038 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0039 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4c30bc6e69598a9e79d9571eedd41ffa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0040 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e140a623d7146bf12857928255944bfc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_2" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0041 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0042 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_15081110ac0a120f7656efe9b2f4b243" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0043 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0044 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_4" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0045 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0046 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c2834dfcad608f499017c8d3dd7c3317" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0047 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0048 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b01701a043b8dd99f26d6147c306f166" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0049 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0b23b9ad9f12b8fc28e61bff35382e32" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0050 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0b23b9ad9f12b8fc28e61bff35382e32" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0051 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0052 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_991df9a4e85f5c69b2489b1877be1c8a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0053 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0054 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7ac3cea3e2273aae4c7977ff28cf12d8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0055 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a80cd992960ca4e7ba926088f846b1f3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0056 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0057 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3dbf6c2cd2886e109ef90dcce86638b7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0058 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7bd352e5e4b886e4f8d399d4784c4e72" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0059 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0060 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0061 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c458ff2d515beb8f44158cd3636a7400" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0062 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0063 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0064 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0065 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0066 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_927c37aff1985dca3a480112dcc5320c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0067 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2050fc6fe8629092d6969251a507616c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0068 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5c8ebc5c79771f3df92fa0887f513bd8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0069 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0070 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0071 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0072 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0073 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_070330dc3be59c1cf38f8c5d99225424" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0074 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0075 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_eac14a3b805ec7ce3f4759f2fcfb40c4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0076 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0077 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4e985f8b23b2905e69ab01ddf8d3614f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0078 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4f055c6d104f67955b2fc107928fe0dc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0079 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_37aa942fe6ff96ed9a342004bec8868f" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0080 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4f055c6d104f67955b2fc107928fe0dc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0081 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4f055c6d104f67955b2fc107928fe0dc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0082 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e8ef47e85c79ee608837cc415c05c43b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0083 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_28570bd8351c62f6e0c8e6211e57a6e8" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0084 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0085 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d97b710a90a979a9ba1fac5e1ea6c332" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0086 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2fc0e1cc88342b123de53b0a7e3159ca" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0087 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9049d2d9e4b4ee0c20616207952aadc3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0088 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_aa2b44cc0a62e2d8317e273766b344a0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0089 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_57ec1f7687d6ffa2ba87cf4cc7340481" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0090 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f659b493cd16246e9de665422422669b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0091 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0092 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0093 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0094 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7409e48a419e2433736cf06de22fbeaa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0095 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_4" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_4" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_1" ascii wide fullword
        $pos9 = "SDUP_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0096 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0097 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0098 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0099 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0100 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0101 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0102 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a917375aa89de6b2b1821509deab6eea" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0103 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d68a7f00713f10a63b1c459a67eeae6e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0104 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b43594f7ea2ee4057e02592951652a1a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0105 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0106 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8723dfe3046b2e6545d35e1fffd37d94" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0107 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0108 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d1d2d6ec47a47c4ac19557affe352874" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0109 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b443b975071663f03bbca175e6665796" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0110 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_42d586a59a1fd118456d162d9609d545" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0111 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_beaacbfb25deb5ebf86a642b447950fa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0112 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f676a6dd45b5ae6676515f12cfc14321" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0113 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_90cf95ecd64949f490339642872dda87" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0114 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_90cf95ecd64949f490339642872dda87" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0115 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_90cf95ecd64949f490339642872dda87" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0116 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a9640ad456aa6f6fa348957c2d652787" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0117 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_756fdea446bc618b4804509775306c0d" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0118 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7c2c71dfce9a27650634dc8b1ca03bf0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0119 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0d9161408aa99ef99532d2571935b51a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0120 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f86dec4a80961955a89e7ed62046cc0e" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0121 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_02a1aec9e3acabd2f78bd3043860534a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0122 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c6da07369598089954b5912e6ef7be34" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0123 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4a7467875006881ac9a54f27b816f3ac" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0124 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0125 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b10948bc36a0f045614938a47880ba90" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0126 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0fa5606247936d802dca1a533acf0cc1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0127 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0128 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1e6b456eed015cc8476b38993407e4c5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0129 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0130 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d6f7916f9bfbcd1c61b934a2411bb3c5" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0131 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0132 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4eb4448173bfaf01701e02a7966abda0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0133 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a673946f3abdec2477cd32a41983c2e9" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0134 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0135 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0136 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a15732efc710240ffc55c41aba98990b" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0137 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5e484f9442f15854595f6aaa99282a6b" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0138 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0139 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0140 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0141 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0142 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_199c3b2f92d728912bb206ea499d43f1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0143 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f1887203a95e61739aae241d38b89790" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0144 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd59c45fb572470d699874dadf648ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0145 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd59c45fb572470d699874dadf648ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0146 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f1887203a95e61739aae241d38b89790" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_5" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0147 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0148 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_184ce2699c59e05f9b52a89953417833" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0149 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0150 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_54663fb7ae13d79ea3b0bc8d617a5beb" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0151 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0152 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd59c45fb572470d699874dadf648ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0153 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0154 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0155 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0156 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0157 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0158 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0159 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d2fcd202df30bead5804bbe06862f7e3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0160 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_393b8b540f5ff5e8a3da7e868e94fa1b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0161 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0162 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0163 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6a92ab663de3ecd4063c87695c1ffbc2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0164 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0165 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_db11bdf35756610e62937e93f513cb1b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0166 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0167 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0168 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0169 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19668c85de12e47a09378b664ab8bd1f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0170 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_55f63daaf5a7dc77214d0a6caa3e7961" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0171 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_50f8a2255c4baf188eb0098c86160f78" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0172 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_44be8f724b02edba07fcdf4699de6c3f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0173 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cfc1cb534b71bf7f1a7ecb5048f0445e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0174 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0175 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0176 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0177 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0178 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0179 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0180 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c581e778ba559d8e6a1073ed4b145b6f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0181 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3d95adbf13bbe79dc24dccb401c12091" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0182 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_aa8f86d3a461e3bb5c2c345ae14ca631" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0183 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_06ee63a1ba5683d63b0a231242cd396d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0184 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3c8577ca4bab2f95cc6fc73ef1895288" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0185 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b2c87e30ac29fd4e3024b6df9473add6" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0186 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0187 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0188 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0189 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0190 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0191 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6f669e0f30d9c1149a0ac23bd6f297af" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0192 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6c1722e35f84eec8d4603956edc22054" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0193 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0194 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7be4c98eebb39d282cdffc1cea8fb470" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0195 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd59c45fb572470d699874dadf648ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0196 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ee32a7d07aff9fd88159f3d8028f0500" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0197 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0198 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_015974618e9105226f001019d35e62e5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0199 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_48c67d6a901541a84e7e8bc49cd63032" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0200 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_abf5478f4389a6eaed55e5500b601300" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0201 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_015974618e9105226f001019d35e62e5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0202 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e3e1ba523cf61b826993834dca364e87" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0203 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_eba1c75dfc0cd44a30f978930436fe7b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0204 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0331ca1875ee1266bf09953125b712b1" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0205 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0206 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3f078bb49a6b900ae88da6b72ee66d1e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0207 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_015974618e9105226f001019d35e62e5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0208 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b9a828eedab63fed364da587e7a28d45" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0209 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f90a14dd2332ff9643765af2c5693f58" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0210 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0211 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_386a45e4444d2c3e447c1c36bbdb80e7" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0212 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2727f1bbd099fb2b359b7df625ad4dd0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0213 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f2e0b7b9a08bd8dcaf133d9278ecdb47" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0214 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_199c3b2f92d728912bb206ea499d43f1" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0215 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5e92f32f651506f0575c80a2bef24448" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0216 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6a92ab663de3ecd4063c87695c1ffbc2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0217 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_184ce2699c59e05f9b52a89953417833" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0218 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0219 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6d1f2b41411eacafcf447fc002d8cb00" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0220 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ee32a7d07aff9fd88159f3d8028f0500" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0221 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_015974618e9105226f001019d35e62e5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0222 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0bdef4d92a94790d7d279561a490c5bb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_3" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_4" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0223 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0224 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6cea15fcbfd6616496bbe80d9d9d0796" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0225 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0226 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_563557d99523e4b1f8aab2eb9b79285e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0227 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_98189c14e1871bc2ccfbcafe95194ea3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0228 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ef3fd1c1a81435e51fcc42212e25d2ec" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0229 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6566b3711ca49b58477b5c9b223b3c79" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0230 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0231 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0232 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_31c1fbf2072b4f50b46f7981d9d104e9" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0233 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_03ae0108c7455c49c94d2d60afa1e57a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0234 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0235 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_afb6e2731c11cfa7cf1be52bdb3d0177" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0236 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0237 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0238 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0239 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0240 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d018da091368ddf894984e8df4922b17" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0241 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0242 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6509b7ced28f1081ff30147e8f487b9e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0243 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5a579c3019a558aa324af2f0bda550e5" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0244 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0245 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0246 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a0d9885ef997d1becff4b3d675dbd131" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0247 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0c8e7bcd452798b457f58e9bd0178322" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0248 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0249 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a58452980f47253c6c85d2302c371765" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0250 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1143274c3ea7cc84e7f9011d1bbd4699" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0251 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1d674eba90f72ef362ed35e1cb122cae" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0252 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_68aea345b134d576ccdef7f06db86088" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0253 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0254 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0255 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0256 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0257 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0258 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0259 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_27cc659f48d1bc794e44d6d20254598c" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0260 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_aaaa8913c89c8aa4a5d93f06853894da" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0261 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_756d47e140fb5764b6e625ca5c18a2db" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0262 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_756d47e140fb5764b6e625ca5c18a2db" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0263 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b656f92de206b8b59854a6470b1a7176" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0264 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b656f92de206b8b59854a6470b1a7176" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0265 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0266 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0267 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0268 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0269 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e6ccd02b8153be4667fdeae2d11db225" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0270 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0db5122541c535013699ed54854d9680" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0271 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0272 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b4c7cb5077bfbbf4ce55907dcd0ddc65" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0273 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_04422b9f28d0390e2369bbd1aee3e144" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0274 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0275 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0276 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_83d796265350c32d1620e20795556bfb" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0277 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_97de38df25bb86ed5773a338d673d7ae" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0278 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0279 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0280 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0281 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0282 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_23399c21b0aa604a8aa13da9702198d1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0283 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_281390d21b787569ccc2303fd6dad5ce" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0284 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d20e8b584b1e294911b88a699c987910" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0285 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_835c0fbcc6459f6264f92edd519c6e5e" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0286 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b84fd50f2389cfd5bd83e2cf062986d1" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0287 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b84fd50f2389cfd5bd83e2cf062986d1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0288 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b84fd50f2389cfd5bd83e2cf062986d1" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0289 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_efc781a9dce988c8471cb46e84b69fd9" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0290 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d6a8e0436f1920a9caa4b8885c9c24ad" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0291 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d6a8e0436f1920a9caa4b8885c9c24ad" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0292 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d6a8e0436f1920a9caa4b8885c9c24ad" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0293 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0294 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea4e67a31ace1a72683a99b80cf37830" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0295 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0296 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_3" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0297 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_300c10a50c3de5414c631eda8f77fc0f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0298 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d2cb8c6990325bd3ed0846715a3f2133" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0299 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea6c26ee328343a3e92009b0fbbc8e7a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0300 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2f58585fc731a3646ea640dd58abbda7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0301 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2f58585fc731a3646ea640dd58abbda7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0302 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_43e5d7f630d7b07f03bf2c008cf04285" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0303 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c8a1182b55abcee435b2b4653b21c9e7" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0304 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_3" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0305 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea4e67a31ace1a72683a99b80cf37830" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0306 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f108efab351dd21acb187c36805c5bbe" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0307 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_536594a38d77bbdd59a12634f65863be" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0308 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0309 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fe65a1f7486a2b7fbd4091fc108e3b31" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0310 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0311 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_835c0fbcc6459f6264f92edd519c6e5e" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0312 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0313 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_070ff6afd87a229a728220c23b97b8ce" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0314 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0315 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a5d8d3bddce161fe65c4f476bd18c6da" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0316 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_88962f6760ea005847fb88b87e8ce1fd" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0317 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0318 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 9
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_60cac63ce565dc8e9520aaf7ad1d9bd7" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0319 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0320 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0321 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0322 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_536e9ff534cd2465d5ed4c3f5c6dd4e3" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0323 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "SDDI_1" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0324 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a61874996ef957c79786ba3bba5ffda2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_3" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0325 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0326 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0327 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_13909e13bc7a3ef67a55b96a4b540893" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0328 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0329 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0330 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0331 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_792815bf8db83c1649d8a1ce3f626475" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0332 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0333 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0334 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0335 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_50b2c2113da5d71520328a338a9d525f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0336 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3bfdfe7fdedde57f8d113c7e630bd750" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0337 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0338 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0339 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0340 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0341 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0342 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0343 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0344 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0345 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5623df6c548fad12f71d235627729e47" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0346 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0347 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_32122f333e5389674e4bc7e05959e542" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0348 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fcf1390e9ce472c7270447fc5c61a0c1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0349 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a2293d617a2d42d810e0f0af44350ce7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0350 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0351 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ad9f6c8b0f38d755f66fb877c364f60e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_2" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0352 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0353 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0354 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b89f3af6e8726c625cba8a18b46cbaf3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0355 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0356 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dc25ee78e2ef4d36faa0badf1e7461c9" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0357 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_21d171d8652b011644031de33568cbcf" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0358 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0359 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0360 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9f6e89a1c9887d95e8374b4cda8a71c7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0361 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0362 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0363 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_55ad605eca715f8b898cdab75b98ba54" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0364 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f21b9f4ed04fb68076e88d1363ed51e4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0365 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_85b38dea9ccc7e989af3e311a6bb3846" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0366 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0367 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e9aef503b3e4a8eb831af674be5da9e3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0368 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5c06a288f07d43206aca52d5d94444b2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0369 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_829da329ce140d873b4a8bde2cbfaa7e" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0370 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0336658842541b9e17744ccc2800922a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0371 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0372 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0373 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a7b457d95a61ac70fd2b86bfae649b5a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0374 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0375 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3a2f812f2b473efc33d336491680df9e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0376 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b9983337585a5531070ddcc78e55fc2d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0377 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0378 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6668be91e2c948b183827f040944057f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0379 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1809fec2059dccb23891231e67cccfd1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0380 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_48363177332cef840c51cef50a86516c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0381 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_3" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0382 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd8144b08ab80db33cdc6fa6c39db0a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0383 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6668be91e2c948b183827f040944057f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0384 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0385 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0386 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_514c554c4eccf8b5d18d8453867113c6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0387 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c900f0b45b7574481cc6a21428393566" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0388 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0389 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0390 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fcecb109cd51f9ec6659a40269cd21c6" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0391 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9a7ebf1a69de9b324d0d1f73a7d054a0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0392 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_22ef4b1ac8bdd15121c07aa13ab8e94f" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0393 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0394 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a587116cc4241097b364fa915d1c4c46" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0395 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_474031ee85b355592e6b4f7d7327e399" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0396 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c6b4c2eec8a93016c63563421e15f011" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0397 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4511896d043677e4ab4578dc5bcab5a0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0398 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_21506be3202517bb1e8cd3e1062868ad" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0399 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0400 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0401 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0402 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f3365777c64be56b4998dc4b02b58f1e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0403 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c3999372aa5e8132ef67e26a98a6ced3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0404 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0405 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0406 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0407 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e46bf7b71759cdd01f01f59c85b3ed1c" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0408 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0409 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4563c74acbd357d386b177e402b96ce4" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0410 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ac25f5a88b067ef166efd1cbfb31ef12" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0411 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2580676c6bc8cc004118bc7178886d83" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0412 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b76363e9cb88bf9390860da8e50999d2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0413 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0414 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0415 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c0df013463ae9c6441312a1218343a59" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0416 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0417 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0418 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0419 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0420 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0421 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b1eb985407d404811ad25dcff76a8017" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0422 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9e9b9dc9a1d7fc9680151ec542607c93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0423 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_822ae775303d14fd9c529b33f0deaf77" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0424 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3377bca5166dd43d5ed449b0db6f1ea4" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0425 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0426 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d9015199fc550f4d12cfbd6fab74e595" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0427 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0428 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0429 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0430 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0431 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_afd7f49f71a4c196b8327a3d6c1e7f8d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0432 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_59be791b1997a927679d8bcc1773dad8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0433 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0434 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d8c52655a835ecb2c6fea489c7c7674b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0435 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0436 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3e040a184666b793e8b84904205dc569" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0437 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_92be4bf7cb83ac405a16f7ce39bb2989" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0438 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0439 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9a242c3f2a6a5326096a83352fc74cfc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_0" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0440 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0441 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4dbb8565a3af7ad0eaed683cddb0f9e1" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0442 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_995d859dc5c5cdfbe9d72008a77e5890" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0443 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0444 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5ad3b93adc2f9b7a31e634988c069f77" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_0" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0445 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0446 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0447 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0448 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cd8ebea09892dc08987d62be19403754" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0449 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0450 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0451 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d986dd84d593c1266f1531c47644f308" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0452 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_82f42ac237dfffea7a5652b206917cc6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0453 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0454 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0455 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d123a69e1a76a1d4c228975990208112" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0456 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_996fe7decbf39b8813e0892e829e72ad" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0457 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d123a69e1a76a1d4c228975990208112" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0458 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0459 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0460 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_edc5bede1d4d23eae237013f09324b61" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0461 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_760f97bda2e3647bcf8ba142002a4542" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0462 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_125adc129c50285a2cd4524417d3fdd8" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0463 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_140966036910a5f510e2a5a7cba50e06" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0464 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_125adc129c50285a2cd4524417d3fdd8" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0465 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_29340e6ca7cc3b9eb89af4981d5214eb" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0466 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_24b46ffcf60dc8d39e8124f411ebd08e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0467 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0468 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c4e6282ffd1ffa097fd4cb2b076f2dae" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0469 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a8500bf410804986a14447eb1494c61a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0470 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0471 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1e6c964d8ff7538cc0a7091b2fbe639b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0472 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0473 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f4d2f65566a93075f8824e97bf321580" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0474 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9976031581d95a75ddb71d199eef7bc6" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0475 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_740550e6f2a46f2a05a2cc82f9117d3f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0476 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0477 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f51a2b1d534f84b14dcb86c49bdc57b0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0478 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_854d5095b28b9ad272060d4d463a6c99" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0479 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0480 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b9f8de16582cbde137fb46ff67f27488" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0481 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_0" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0482 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c48c98d8d11cf51c73b194502a508be7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0483 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f85df49449dfb169075e2a94ff1c3893" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0484 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1059dec3a72d4c311e39c8fc33d5af98" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0485 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1059dec3a72d4c311e39c8fc33d5af98" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0486 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a8eda7b4c6d7ddf14cadd3a3010981b7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0487 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0488 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_0" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0489 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0490 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0491 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0492 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0493 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5529db874583b5635436baabaebb4b71" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0494 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ef4e68789afcd18285283c53e9306c05" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0495 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f08242131de62ca6d7c4b2727b491b3d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0496 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d02245ac5c961d83d0907c826d8ba5c0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0497 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f08242131de62ca6d7c4b2727b491b3d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0498 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1a19a680a05982bdf258e0caafeb3b72" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0499 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_987fe31a9a4cd6eac4ce656a05c3724c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0500 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4fa27ad98716b4898b1b45c71378e3ca" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0501 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0502 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0503 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0504 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b193e4975b360aaa9ff34a6f93823ae8" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0505 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0506 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0507 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0508 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a75fbf174f418163882037d6ea99f755" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0509 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3afa50b5f36641c4aa5cdd508a8fbcc3" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0510 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_066d4e2c6288c042d958ddc93cfa07f1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0511 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7fa974366048f9c551ef45714595665e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0512 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0513 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cd97bd977cef263c697f451ae2c47380" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0514 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_066d4e2c6288c042d958ddc93cfa07f1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0515 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_973d97b59b04de30192c4429f01c1ab1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0516 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea66334e3c2bfce2838f2a75dde8dc63" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0517 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_70b8cfa68ef2c7898ee65b9a0ce218ac" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0518 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_830353e93f5c80d691f8ce13b3aa74da" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0519 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0520 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bdac4e084518b9cc081bc073b01c0898" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0521 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0522 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ec3f01778b895fc65e0f7631cf3a5e17" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0523 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0524 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0525 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0526 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6eb736b73a786957562fd323f3abbe25" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0527 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a448374f8b67c586a912b8de4f455476" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0528 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0529 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0530 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0531 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0532 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0533 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0534 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c0eaca862e71892f0b09074d92f8955f" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0535 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_801793b2be29822524e8824fc3c47535" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0536 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0537 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6ba79cbed2acbe9b8ecc8e14a572f100" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0538 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6d30b16906b169ea050d0261b3a84269" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0539 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0540 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0541 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0542 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dd9df9b9e52b22adb197dae219c6a26b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0543 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bd6c087e94180526f5f9f8579d4f2ad4" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0544 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0545 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0546 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0547 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0548 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0549 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dfaffb91ffd6ccb2db2dd7341b2d718f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0550 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6a3f6cea0915792de2510d93c0b20fdd" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0551 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cef7e711f2eeb92f122893202dc2ab83" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0552 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_52987b0c9bc1f8d9cfa410ece3fade70" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0553 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ad5c5b0f3e2e211c551f3b5059e614d7" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0554 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ad5c5b0f3e2e211c551f3b5059e614d7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0555 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0556 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fdae9ff50494e6d85e30eb5b4158d43c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0557 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c294bc02a6388059f400574db0223013" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0558 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0559 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0560 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5796cf86aaf7e083b78110d975fef31a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0561 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0562 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0563 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0564 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0565 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7f17bee5c6b681d4f6afdf362cb13b3c" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0566 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0567 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0568 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0569 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dbe7c866442b2c90ddc4d147097c4eb3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0570 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0571 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0572 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0c0557a4b34ffa1a6c440529e6db5668" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0573 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0574 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_73f2e145d0122febd498c144642f6a32" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0575 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0576 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0577 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8c4105a8833eb6f5aff1196f6e0fcdfb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0578 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0579 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0580 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0eea09a1e1f24476d6bbc4ac058a4f55" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0581 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56a78d55f3f7af51443e58e0ce2fb5f6" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0582 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0583 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0584 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0b36fc85e0cb5e337c80982db5210969" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0585 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0586 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5b55e97b0e6015b0b9984375f99c4b57" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0587 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1a505af1bfd6237bdbe27888149aa03a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0588 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_64e94c33c977147acdcda6d5ef9c05f5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0589 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_59832a6aab471d59f82d132ce4543b1a" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0590 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0591 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8cd22ebd14b1bac1bb8510734ba35fd4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0592 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0593 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0594 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1377899061d87da1401740a3473f3eb7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0595 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1d1149a81c222ad2107beb460965ab84" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0596 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e6c3aa777d2861625d0bcdf9e9a3689d" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0597 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1e2520b7ae560c4e9fbb840bba3be2db" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0598 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_584ceb8acb3c1b271ac0b8bfc30b61d1" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0599 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0600 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_45e0ed78e9377e4f9832f23ab1452475" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0601 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_3" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0602 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0603 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0604 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c05041e01f84e1ccca9c4451f3b6a383" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0605 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 8
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0606 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0607 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_23a10c0599daa8b4efa6cbee1d51dfd7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0608 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0609 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0610 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0611 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ee110da69c1bbf9874212364ca4db512" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0612 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_40306b615af659fc1f93cfb121cc38d9" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0613 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1839093d1fff859ea6647e5203f3ad35" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0614 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1839093d1fff859ea6647e5203f3ad35" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0615 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6b11af918234585a966ca8fab046dc6c" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0616 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8735e6cad23590d9b5b60978db488a28" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0617 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7b6dd4245c054681d7b6b1f9b76fe984" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0618 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_384d5bb3c0284d042b6f8b6419b843ec" ascii wide fullword
        $pos1 = "SDENT1_7" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0619 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8735e6cad23590d9b5b60978db488a28" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_7" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0620 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0621 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1efe015ade03f54dd6d9b2ccea28b970" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0622 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0623 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_98223af1f2fdb26acc2c5722544be4e4" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0624 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ab0bbfdfcac78131b0b4411b3153084b" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0625 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1dade26821d2cc0972ba73d646a294bf" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0626 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0627 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0628 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0629 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3a2dc45c505e2beb6d3f71145876a93b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0630 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e296ff2a0938b69c6825cf1ff91a1ebb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0631 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0a9aef6c3988a175605d76552a506410" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0632 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3a7d8752e3d4e978a9fe1fcd2ce3b6a7" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0633 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0634 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_beddc31176fbd42897a58cb208f48486" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0635 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_42975227fef47e48b3fda605c00fe10a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0636 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_763440d3de7a8c2836698949fb4f7af7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0637 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5258e65ea568c264cf3e536d81339bf5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0638 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2febb545b22fc82c1d531de3fa84859f" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0639 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bcdcde9a8dd5ae0f93f0322efa1dbf4b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0640 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0641 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_785da9c54c1d786e59e79db4a3337c6b" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0642 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0643 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dfae673057da43365fa35a4d0cac66e0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0644 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0645 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0646 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b47acdd06058eb2b40676c02c89210fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0647 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4f2eb6f530f70bf0bd87392bfbcd7f1" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0648 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5231d45d27faab064697cd89d612e981" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0649 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0650 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0651 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a86e9b24927f8caf6c45f2593a2300fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0652 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0ba783a390ae174dbc5807c6f3d204ef" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0653 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0654 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0ee02506e28d6ab342866f0848f25556" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0655 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0656 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0ebd17a13b40f108ded2cb86c03ee706" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0657 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_600977113aed842192f68fb1457a6d66" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0658 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f26dad9f8445297eee4d3315e0e818a0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0659 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0660 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_16c6bf6371f9e8dfe90c401e12dcd31f" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0661 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b76f0b3eaf26378c9ebe4f7c204e953c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0662 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bf309f28e2e75a572eb2f2244be62b26" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0663 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f26be34d80d272fbd2608db39d5c8add" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0664 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea931bc21ede436bf268fa9ffe43108a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0665 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_29b61e5a552b3a9bc00953de1c93be41" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0666 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0667 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_da4d9e635f7f54701e49245bae5e7151" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0668 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2aeb9a64efb2540095ff8294e9d67f11" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0669 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9884160a03cb40bb136a44e254cf62b9" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_1" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0670 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c41a178995975acd04b2aecf55143573" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0671 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0672 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_51a1d638436da72d7fa5fb524e02d427" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0673 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8326237bddbcd67e70b3b7d55d295f3f" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0674 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_29b61e5a552b3a9bc00953de1c93be41" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0675 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_45c8173bc03679ddb4b58d01ce79a220" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0676 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0677 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cac5a64898b0212b3f734c238c40eabf" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0678 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0679 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c764953e181ce077d1a829deede82759" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0680 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ada1574921758b94bdbbaf1a2bb072a7" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0681 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0682 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0683 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_42b39fab5d41637093f30a54656028ca" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0684 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0685 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3d084c6e7e52ce6272ebd1b27b1d12b0" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0686 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1a4eff9c4d3cb3a6772cfd44c9b889f6" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0687 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_696649fc14aa349944c0462e6b1bdb06" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0688 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_290bcab797eb2c14907ec082e0b22d17" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0689 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e2fbd52fa7b02ff00c94c82776d491b3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0690 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ab689c0d1f75e48b73fba4fa3112f578" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0691 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1ea9f0326cf512ac0eb7dd4bc1a00a19" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0692 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0693 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a79883bc740f2c520976af45297a075c" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0694 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0695 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4a555e252797bcf068cb98bff0858ddc" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0696 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_38ce81b037c7295bf9579168a316eddc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0697 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2ddf2fd03809d79498e3dc5566a15b66" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0698 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0699 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_58402b8979a3d8374f0d15065f5fe79d" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0700 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b9fa114a16131fe7246a223464c754b0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0701 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_213d96de9d9d571c94c2ef33b9682892" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0702 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3c015aab1f0cbc91b9d5dc2efdec265b" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0703 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_62f628538e3c61be2e3186663f4b6cfe" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0704 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_aa60e70795d973723830cf7229b55a64" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0705 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0706 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0707 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b78ecf47c0a3e24a6f4af114e2d1f5de" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0708 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6ff4661f5ac7277e97a6aebb3747ee16" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0709 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_51c0c13d7e58e223d3a0675a306ee29d" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0710 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3341a6887f004e4fc82a0c3b0aa46fde" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0711 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0712 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0b393356443baf4ee46c796661de1099" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0713 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0714 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_98f67c550a7da65513e63ffd998f6b2e" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0715 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0716 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0717 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5002e9b875baf28d02e9d97d5ed6b2a7" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0718 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_56df82d623df1ba592f3c62b76900b3b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0719 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0720 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0721 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5aefb555da349593a2c4f6f3ef54f8a7" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0722 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0723 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0724 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0725 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0726 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0727 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0728 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0729 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0730 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_798e86ce43c6c756580e060a65d134f9" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0731 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0732 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0733 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ea7e7da6c1f6e279d3565356bfca5fba" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0734 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_308f6e5717c80fbda640d081ccf649e4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0735 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0736 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0737 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0738 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0739 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0740 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5d842fb7215bce40485e598d67956fa7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0741 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e660360e9b49d39062886798924e4f6b" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0742 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5b97b699960a77468209fbdfcbcba9ec" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0743 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_01b33103124fc9184c622a68adc0db2c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0744 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0745 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e867c507f4728897d9e273f6db324e5a" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0746 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19f0b3d2ee05f9f69be857786f0a7be4" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0747 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0748 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0749 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0309f345269cd9af3b42f8f4aa807e76" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0750 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4182fd8d83730115cc46da88cd0978c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0751 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4182fd8d83730115cc46da88cd0978c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0752 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a90cc1b6f902761feb40477393138296" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0753 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0754 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2f4e6a9c8ec2d84a54182c7b9fa1cc58" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0755 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0756 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b26046a9f4930e3c998e03b26f7bab74" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0757 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0758 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8b512f0a0b2cd54ff600ee8ace8b2bd0" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0759 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0760 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ff81011ab3449dee85df51db7b508091" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0761 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a1987c4dfef703391c65547d45eb7acc" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0762 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_86f73ba4a5b0bd6d0633bc10b0ac18f2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU1_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0763 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4559d1602669b68de352c9c26c5d967" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0764 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0765 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0766 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_21829bcb83e2224c2104cf7cefe96c53" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0767 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0768 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_908502d3241a04cd06b259e5c173a60f" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0769 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c6245913beba052525a6c0ed94e44ff0" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_8" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0770 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0771 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5ca6a4f926acaf79e41109061c7e5b6c" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0772 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e29976161a141f5f92fe5bca09916305" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0773 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6e7f9a29f2c85394521a08b9f31f6275" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0774 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7eae418c7423834ffc3d79b4300bd6fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0775 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0c473655039a754e9f814d9a583e5330" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0776 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8effd33c0c7d3209e4d0dde05803b13b" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0777 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_edce1e4f666df37647680dff64999cde" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0778 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3b10593507b05b3e16c2399b746b5608" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0779 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1227b8a7d56af7228436b4d89f285cf5" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0780 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0781 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0782 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8cb869f42d9744fa3286b04b1d083ca7" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0783 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3aad84cb841fb1678d4cff62d246f5ec" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_7" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_4" ascii wide fullword
        $pos8 = "SDU1_2" ascii wide fullword
        $pos9 = "SDU2_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0784 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1efe015ade03f54dd6d9b2ccea28b970" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0785 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0786 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0787 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0788 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3abe302b6d9a1256e6a915429af4ffd2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0789 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0790 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3abe302b6d9a1256e6a915429af4ffd2" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0791 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e782378f2d642756b08dd3e1456256c7" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0792 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7ed0d71376e55d58ab36dc7d3ffda898" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0793 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_572e3147b52a8a182bb424a11eea2bc5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0794 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bf5a4aa99e5b160f8521cadd6bfe73b8" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0795 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0796 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0797 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0f907acfe861920cd55775c62f670cb2" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0798 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0799 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0800 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7848011b763d00cd02658995847dd30b" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0801 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e160ef8e55bb9d162da4e266afd9eef3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0802 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0803 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bf5a4aa99e5b160f8521cadd6bfe73b8" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0804 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 5
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0805 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_19880b8bd511fabdc69b9d7ebd58f275" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0806 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0807 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b34f154ec913d2d2c435cbd644e91687" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0808 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0809 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0810 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_127d7b931dc3731e782c23c78259af73" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0811 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0812 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0813 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_04d77d421b8e5297898a3fce39d74267" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0814 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_86d018b5958d6ee3306f74df5ad0b6fb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0815 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0816 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0af6cbe68a12de6353b72b2b65dac90a" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0817 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6de0441def4fbab96cfd7c37ed9976d4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0818 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0819 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0820 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0821 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dae02f32a21e03ce65412f6e56942daa" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0822 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_00ec575575de41d0435d66fe37ebf010" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0823 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_00ec575575de41d0435d66fe37ebf010" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0824 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0825 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0826 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e2a592076b17ef8bfb48b7e03965a3fc" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0827 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_11a1a39236b21f26901723638d814d07" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0828 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4a6d285c99bdb73e593491b15a4c14c" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0829 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a4a6d285c99bdb73e593491b15a4c14c" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0830 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0831 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0832 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0833 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2d19099d1904dd0b51b1aeddbc146872" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0834 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dae02f32a21e03ce65412f6e56942daa" ascii wide fullword
        $pos1 = "SDBLK_192" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0835 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ad776f537988b97c36b2101a62f689be" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0836 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0837 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1f23f452093b5c1ff091a2f9fb4fa3e9" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0838 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_73d189c842cb51c1f0d99b6e94ba6f52" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0839 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0840 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0841 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0842 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0843 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6e7f9a29f2c85394521a08b9f31f6275" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0844 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0845 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0846 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0847 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0848 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0849 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0850 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0851 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_0f6f5c0e56391d4d95421e0a0450d196" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0852 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0853 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0854 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0855 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0856 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0857 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0858 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0859 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0860 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0861 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f14eb02bc6e4e96d4b116ed67da9e223" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0862 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_be6efde500d12f8d4cb66574c8b0de66" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0863 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0864 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0865 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0866 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_3" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0867 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b3e900583a5149b2521fc2954714dad0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0868 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_7" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_4" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_4" ascii wide fullword
        $pos7 = "SDU1_2" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_0" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0869 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0870 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0871 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_230733e9038957851cf6095ba1fe375e" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0872 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0873 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0874 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0875 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0876 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0877 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0878 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3681be0c4196dc1f0159e8326f6ce58b" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0879 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cda48ebb1fe57d9b31da3a94fc154bf3" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0880 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f815858bb8146375fb6d659cf6f7de7c" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0881 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_be971270bdc2a8fd4ff1ab41bb993dd1" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0882 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f4c39e3a04d0676587a8adcf2ea9f91a" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0883 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b513b6ff92f9b5c15ac75813ce229ad0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0884 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0885 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0886 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5b1aff3fca1c9b0f312fa66041b0a4f9" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_8" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0887 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0888 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_02bc376d1ae63a2fef892492d891a666" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0889 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0890 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0891 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0892 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_231ae748dbc4fa94aca4a2ab6a3f3a91" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0893 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_96baacc90461fcd4b5d9fcc50047c098" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0894 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b708bc91029a5428d40eddd35d2240ef" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0895 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5396cb3c2c0a90a20f01488724a0b793" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0896 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9dda1a1d1f8a1d13ae0297b47046b26e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0897 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b2deb6462ddc9e096b1ba263bc3b3e01" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0898 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f4639a0b3116c2cfc71144b88a929cfd" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0899 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ccd971500e6b6446ec4def65a9719b08" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0900 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_3" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0901 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0902 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0903 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0904 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0905 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f4639a0b3116c2cfc71144b88a929cfd" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0906 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0907 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_74b0d004a012cef41e106f80a1b919df" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0908 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bb8b51bfd9f71c7452726205f579a090" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0909 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0910 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_21371b611d91188d602926b15db6bd48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0911 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0912 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6ae7a38b7b305ae6ee2f7da26c6e862d" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0913 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2339ac77bf9371500ebbf86df3a10d43" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0914 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0915 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0916 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c2c78f70fdf666880d3362a6470ad28e" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0917 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0918 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_af5568a8a40457d6c8ee167ed64fa5ae" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0919 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0920 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0921 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4ad6ea9109374df36a6d8f85efee20c2" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0922 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0923 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0924 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_5" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0925 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0926 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7b0e053182fb56cf2c0e8d312e987242" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL2_2" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0927 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0928 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0929 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0930 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0931 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3cf35393c7df6b40c9e6f3d12c5ffa69" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0932 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bb9dc484d891a7cf70c5c51b76b5d7db" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_8" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0933 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b34f154ec913d2d2c435cbd644e91687" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0934 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7c2a86f67338210064828993e7f36870" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0935 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_1" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0936 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0937 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e67fae7208c4ff253bfc762c234e05b1" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0938 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_6a50fba0b2beed26e23e37e0922bd3df" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_5" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0939 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dfe9e05899b669639a906e7d324950b3" ascii wide fullword
        $pos1 = "SDENT1_9" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_3" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0940 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDL1_7" ascii wide fullword
        $pos3 = "SDL2_5" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_2" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0941 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0942 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0943 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDLO_1" ascii wide fullword
        $pos5 = "SDRAT_1" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_3" ascii wide fullword
        $pos8 = "SDU2_4" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0944 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_24a8ecd73626ea109270e4a29851c3b1" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_1" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0945 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_3ebfbb4bf01d3e1f5d7ff885e2b361c2" ascii wide fullword
        $pos1 = "SDENT1_10" ascii wide fullword
        $pos2 = "SDL1_6" ascii wide fullword
        $pos3 = "SDL2_4" ascii wide fullword
        $pos4 = "SDLO_2" ascii wide fullword
        $pos5 = "SDRAT_2" ascii wide fullword
        $pos6 = "SDREP1_1" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_5" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0946 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0947 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_1" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDREP1_0" ascii wide fullword
        $pos7 = "SDU1_4" ascii wide fullword
        $pos8 = "SDU2_6" ascii wide fullword
        $pos9 = "SDUP_3" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0948 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9a4eaae04a75e7d62db28fb1c73d7b70" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0949 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0950 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0951 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0952 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_82ece47a5449a05b5739e98f2d71ff9e" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0953 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4a7467875006881ac9a54f27b816f3ac" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0954 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a5bdbc5ebc2d3acc030fbc71b2b2facb" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0955 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_abdccaeba6424aa8679cc5336ba0ba47" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0956 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0957 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0958 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5d9d31bb2b0986ecc4182d0cbaa1c1a4" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0959 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0960 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c9f7e018b269f1b5fe81cf757d6f8e93" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0961 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_82c23e1ee79c35a4b779a3040d232a07" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0962 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0963 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cb55ef8ddff6ca096823fd960459bc3a" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0964 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_39a613f0d59cc3ef3bbadfe701521e7c" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_1" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0965 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_875a1634331d344707689db6d9489063" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0966 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a1ffb2dee3f2bd7fa6ea833c618895d8" ascii wide fullword
        $pos1 = "SDBLK_12288" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_6" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0967 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_eae719b7384e30dfa50a17f56fc10efb" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0968 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f5f9584a0fdeb7fc8c432737f79cf58f" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0969 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d6ebb38fec25832d438423d4037579e8" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0970 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ff63dc9c65eb25911a9bc535c8f06ad0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0971 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_87bed5a7cba00c7e1f4015f1bdae2183" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0972 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0973 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2f1bd18996751381945704931ace5332" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0974 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 4
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f51e8df6bd6c2af7857cce5930a68887" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0975 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 3
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9a83a05f751d90a83ed0413e0d8eb676" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0976 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_eeb95284c509c0cd676bb6384e0e301f" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0977 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2715a19d1d4a50604e0ace50d5e16153" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0978 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cb5482a0fad978688db5ffd0e59e43ac" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0979 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 24
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_987b9d7dc84d935c3675da82d40e06f2" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0980 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 7
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f71b9cb9891e9cf4bae79d2b5aa115c6" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0981 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 6
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_433637d5d88b1ab11a7e5bfc30abfe93" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0982 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_526fe4b73ae0b7c8133f48c9bbea9505" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0983 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e1b9538cb66d7213d7937a77000964f6" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0984 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_27ca6f1b27f540e38f487efce4782e42" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0985 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5db1361d34b46103924e72350663b6e3" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0986 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dc195339b27b4fd5a57110edcd4091c0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0987 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9a4fc332982336bed32e6b1dc80be347" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0988 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fcb54e41e8df228eeaa37df1acecde64" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0989 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_97510e08b27860260a6b4085182271af" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0990 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d4755b9a9aec93c05c955ca11140bdc5" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0991 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_709bff5b052da35274d637706fb01b1d" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0992 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_099c0646ea7282d232219f8807883be0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0993 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_427d9adcbfac8be53d865e8dcb0bdd6f" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0994 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_4afe698a4ff3f157978858a4a5de1db8" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0995 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0996 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b2491f91b932b5e67844520efb025825" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0997 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d86e96cd523f0d88359af350afd73632" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0998 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_0999 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dfe71ea3b85a666eef05134056ae9d05" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1000 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f6ee633166e72a1d10f4f54440093ac0" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1001 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dae02f32a21e03ce65412f6e56942daa" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1002 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_004aa8289c646ab1dec1a15d73702140" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1003 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1839093d1fff859ea6647e5203f3ad35" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1004 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_9bc2d597fd7126e41426db0472ea1363" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1005 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_2ca9b2784e228d8f4506632b2b5c62ed" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1006 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_07b1ef3258ebab64b9ed2d10baa12dbc" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1007 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a7a46e8048e804699368d22fff8c2cfd" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1008 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_24044a6c22361686766e82401ef4912e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1009 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_208d42a9b248c38bd314a7688d20d4a3" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1010 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_adf05e4ae4084c6bf3a2c6a5da309837" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1011 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_bba32367279942df914c42050a9be388" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1012 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_a56934040bb7998eb09f75c554f918ec" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDL1_5" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1013 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f171bb6c6f6b1d6d32649a265a2ed44a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1014 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e72f606dd0982c47d40a1b2d2827cdc0" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_6" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1015 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_896bd4c3b553275a07449e8e12ceb759" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1016 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_7" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1017 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1018 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_89766042e29aed5fce63c7340618b000" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1019 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_763e9e576ac4f8f5d8c94582bd0a0f4a" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1020 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_7b85b4007e97101d5d345ff9023ba03d" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1021 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_e7de1a10ece3ac9cb12c5c2fb0c2137e" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_3" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1022 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_ac95dacb2904d888e6ef077884b26ac7" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1023 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b0a27ad0d5f8ae3c1f704e67e39e15e3" ascii wide fullword
        $pos1 = "SDBLK_768" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1024 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_914685b69f2ac2ff61b6b0f1883a054d" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1025 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1026 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f4492804ef800c5af0eb5787c534d586" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1027 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_61259b55b8912888e90f516ca08dc514" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1028 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_646167cce332c1c252cdcb1839e0cf48" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1029 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_451d5edd90f05ed2ffedbb8a3f034cb5" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1030 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_dae02f32a21e03ce65412f6e56942daa" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1031 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d2106a117e30ea0e996648afbed2d7e6" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1032 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_d189d43af23bbb5425431a74f9f591c2" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1033 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_8fec1822a77f67d0edd5b706c96f40bc" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1034 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f206bf4934412e0139dfd76edfc7dab0" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1035 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_1329a392a27bb099e5f0069fb4bf5f7f" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1036 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b0b6736b23a4c40d8083fa0336038a2a" ascii wide fullword
        $pos1 = "SDDI_0" ascii wide fullword
        $pos2 = "SDENT1_9" ascii wide fullword
        $pos3 = "SDL1_6" ascii wide fullword
        $pos4 = "SDL2_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_2" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1037 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_cde9adcbea0243fbc6ee703199b5c401" ascii wide fullword
        $pos1 = "SDDI_1" ascii wide fullword
        $pos2 = "SDENT1_10" ascii wide fullword
        $pos3 = "SDL1_8" ascii wide fullword
        $pos4 = "SDL2_5" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1038 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_372dad7e771f409df9ab1b912548c291" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL2_2" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1039 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_5436687cad9eeb8d4746b898301812f0" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_3" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1040 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_b8f2495c35890d001b17b1171df8eea9" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_4" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1041 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_5" ascii wide fullword
        $pos5 = "SDLO_2" ascii wide fullword
        $pos6 = "SDRAT_1" ascii wide fullword
        $pos7 = "SDREP1_1" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1042 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_6144" ascii wide fullword
        $pos2 = "SDDI_1" ascii wide fullword
        $pos3 = "SDENT1_9" ascii wide fullword
        $pos4 = "SDL1_4" ascii wide fullword
        $pos5 = "SDLO_1" ascii wide fullword
        $pos6 = "SDRAT_2" ascii wide fullword
        $pos7 = "SDREP1_0" ascii wide fullword
        $pos8 = "SDU1_4" ascii wide fullword
        $pos9 = "SDU2_5" ascii wide fullword
        $pos10 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1043 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_987b9d7dc84d935c3675da82d40e06f2" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
        $pos10 = "SDU2_4" ascii wide fullword
        $pos11 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1044 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_c484513c371a4a0eb15e568b604daeee" ascii wide fullword
        $pos1 = "SDBLK_3072" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_7" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_2" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
        $pos10 = "SDU2_4" ascii wide fullword
        $pos11 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1045 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 1
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_fdb040766d241b18637c17cd8a88d322" ascii wide fullword
        $pos1 = "SDBLK_1536" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_5" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_1" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
        $pos10 = "SDU2_4" ascii wide fullword
        $pos11 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}

rule APIARYM_malwarebazaar_temporal_Lambda_d2_1046 {
    meta:
        source = "malwarebazaar_temporal"
        generated_utc = "2026-11-29T12:31:58Z"
        model_version = "APIARY-Baseline"
        category = "Lambda"
        train_support = 2
        val_precision = "1.0000"
        val_fp = 0
        d_min = 2
        k_ratio = "1.0000"
        config_hash = "c9cd72b4f2d7"
    strings:
        $pos0 = "IMP_f34d5f2d4577ed6d9ceec516c1f5a744" ascii wide fullword
        $pos1 = "SDBLK_384" ascii wide fullword
        $pos2 = "SDDI_0" ascii wide fullword
        $pos3 = "SDENT1_10" ascii wide fullword
        $pos4 = "SDL1_8" ascii wide fullword
        $pos5 = "SDL2_4" ascii wide fullword
        $pos6 = "SDLO_2" ascii wide fullword
        $pos7 = "SDRAT_1" ascii wide fullword
        $pos8 = "SDREP1_0" ascii wide fullword
        $pos9 = "SDU1_3" ascii wide fullword
        $pos10 = "SDU2_4" ascii wide fullword
        $pos11 = "SDUP_2" ascii wide fullword
    condition:
        all of ($pos*)
}
