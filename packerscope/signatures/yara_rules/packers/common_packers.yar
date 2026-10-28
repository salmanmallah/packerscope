/*
 * PackerScope — YARA Rules for Common Packers
 * Defensive security research and malware analysis only.
 */

import "pe"

rule UPX_packed {
    meta:
        author = "PackerScope"
        description = "Detects UPX packed executables"
        packer = "UPX"
        confidence = "0.90"
    strings:
        $upx_magic = "UPX!" ascii
        $stub1 = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 83 CD FF }
        $stub2 = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 89 E5 8D 9C 24 }
        $stub3 = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 }
        $stub4 = { 53 56 57 55 48 8D 35 ?? ?? ?? ?? 48 8D BE ?? ?? ?? ?? 57 31 DB }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $upx_magic or
            $stub1 or
            $stub2 or
            $stub3 or
            $stub4 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == "UPX0" or
                pe.sections[i].name == "UPX1" or
                pe.sections[i].name == "UPX2" or
                pe.sections[i].name == ".UPX0" or
                pe.sections[i].name == ".UPX1"
            )
        )
}

rule ASPack_packed {
    meta:
        author = "PackerScope"
        description = "Detects ASPack packed executables"
        packer = "ASPack"
        confidence = "0.85"
    strings:
        $stub1 = { 60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01 }
        $stub2 = { 60 E8 02 00 00 00 EB 09 5D 55 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub1 or
            $stub2 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".aspack" or
                pe.sections[i].name == ".adata" or
                pe.sections[i].name == "ASPack"
            )
        )
}

rule MPRESS_packed {
    meta:
        author = "PackerScope"
        description = "Detects MPRESS packed executables"
        packer = "MPRESS"
        confidence = "0.85"
    strings:
        $stub = { 60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30 03 F0 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".MPRESS1" or
                pe.sections[i].name == ".MPRESS2"
            )
        )
}

rule FSG_packed {
    meta:
        author = "PackerScope"
        description = "Detects FSG packed executables"
        packer = "FSG"
        confidence = "0.80"
    strings:
        $stub1 = { BE ?? ?? ?? ?? AD 93 AD 97 AD 56 96 B2 80 }
        $stub2 = { 87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 FF 13 }
        $stub3 = { BB D0 01 40 00 BF 00 10 40 00 BE ?? ?? ?? ?? 53 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        ($stub1 or $stub2 or $stub3)
}

rule PECompact_packed {
    meta:
        author = "PackerScope"
        description = "Detects PECompact packed executables"
        packer = "PECompact"
        confidence = "0.85"
    strings:
        $marker = "PECompact2" ascii nocase
        $stub = { B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08 50 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $marker or
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name matches /^\.pec/i or
                pe.sections[i].name == "PEC2"
            )
        )
}

rule NSPack_packed {
    meta:
        author = "PackerScope"
        description = "Detects NSPack packed executables"
        packer = "NSPack"
        confidence = "0.85"
    strings:
        $stub1 = { 9C 60 E8 00 00 00 00 5D 83 ED 07 8D 85 }
        $stub2 = { 9C 60 E8 00 00 00 00 5D B8 07 00 00 00 2B E8 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub1 or
            $stub2 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name matches /^\.nsp/i or
                pe.sections[i].name matches /^nsp/i
            )
        )
}

rule Petite_packed {
    meta:
        author = "PackerScope"
        description = "Detects Petite packed executables"
        packer = "Petite"
        confidence = "0.85"
    strings:
        $stub = { B8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 66 9C 60 50 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".petite" or
                pe.sections[i].name == "petite"
            )
        )
}

rule Themida_packed {
    meta:
        author = "PackerScope"
        description = "Detects Themida/WinLicense protected executables"
        packer = "Themida"
        confidence = "0.80"
    strings:
        $stub1 = { B8 00 00 00 00 60 0B C0 74 68 E8 00 00 00 00 }
        $stub2 = { 8B C5 8B D4 60 E8 00 00 00 00 5D 81 ED }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub1 or
            $stub2 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name matches /^\.themida/i or
                pe.sections[i].name == "Themida" or
                pe.sections[i].name == ".winlic"
            )
        )
}

rule VMProtect_packed {
    meta:
        author = "PackerScope"
        description = "Detects VMProtect protected executables"
        packer = "VMProtect"
        confidence = "0.80"
    strings:
        $stub = { 68 ?? ?? ?? ?? E8 01 00 00 00 C3 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".vmp0" or
                pe.sections[i].name == ".vmp1" or
                pe.sections[i].name == ".vmp2" or
                pe.sections[i].name matches /^\.vmprotect/i
            )
        )
}

rule MEW_packed {
    meta:
        author = "PackerScope"
        description = "Detects MEW packed executables"
        packer = "MEW"
        confidence = "0.80"
    strings:
        $stub1 = { E9 ?? ?? ?? FF 00 00 00 02 00 00 00 0C 00 }
        $stub2 = { 50 BE ?? ?? ?? ?? 8D BE ?? ?? ?? FF 57 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        ($stub1 or $stub2)
}

rule Armadillo_packed {
    meta:
        author = "PackerScope"
        description = "Detects Armadillo protected executables"
        packer = "Armadillo"
        confidence = "0.80"
    strings:
        $stub2 = { 60 E8 00 00 00 00 5D 50 51 EB 0F B9 EB 0F B8 EB 07 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub2 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".arma" or
                pe.sections[i].name == ".armd"
            )
        )
}

rule Enigma_packed {
    meta:
        author = "PackerScope"
        description = "Detects Enigma Protector executables"
        packer = "Enigma"
        confidence = "0.80"
    strings:
        $stub1 = { 60 E8 00 00 00 00 5D 83 ED 06 80 BD ?? ?? ?? ?? 01 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub1 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".enigma1" or
                pe.sections[i].name == ".enigma2"
            )
        )
}

rule Obsidium_packed {
    meta:
        author = "PackerScope"
        description = "Detects Obsidium protected executables"
        packer = "Obsidium"
        confidence = "0.80"
    strings:
        $stub2 = { EB 04 ?? ?? ?? ?? E8 29 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub2 or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".obsidiu" or
                pe.sections[i].name == "obsidium"
            )
        )
}

rule UPack_packed {
    meta:
        author = "PackerScope"
        description = "Detects UPack/WinUpack packed executables"
        packer = "UPack"
        confidence = "0.80"
    strings:
        $stub = { BE ?? ?? ?? ?? AD 8B F8 95 AD 91 F3 A5 AD }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".Upack" or
                pe.sections[i].name == ".ByDwing" or
                pe.sections[i].name == "UPACK"
            )
        )
}

rule MoleBox_packed {
    meta:
        author = "PackerScope"
        description = "Detects MoleBox packed executables"
        packer = "MoleBox"
        confidence = "0.80"
    strings:
        $stub = { E8 00 00 00 00 60 E8 4F 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        (
            $stub or
            for any i in (0 .. pe.number_of_sections - 1) : (
                pe.sections[i].name == ".mbox" or
                pe.sections[i].name == ".mole" or
                pe.sections[i].name == ".mbx"
            )
        )
}

rule Generic_packed_pushad {
    meta:
        author = "PackerScope"
        description = "Generic packer detection via PUSHAD+CALL $+0 stub"
        packer = "Generic"
        confidence = "0.55"
    strings:
        $stub1 = { 60 E8 00 00 00 00 5D 81 ED }
        $stub2 = { 9C 60 E8 00 00 00 00 5D }
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        ($stub1 or $stub2)
}
