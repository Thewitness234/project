import pefile
import pandas as pd
import math

# ── Feature importances from trained Random Forest ──────────────────────────
FEATURE_IMPORTANCES = {
    'MajorLinkerVersion':           0.0689,
    'MinorOperatingSystemVersion':  0.1100,
    'MajorSubsystemVersion':        0.1681,
    'SizeOfStackReserve':           0.0765,
    'TimeDateStamp':                0.0630,
    'MajorOperatingSystemVersion':  0.0624,
    'Characteristics':              0.0340,
    'ImageBase':                    0.0482,
    'Subsystem':                    0.0563,
    'MinorImageVersion':            0.0301,
    'MinorSubsystemVersion':        0.0566,
    'SizeOfInitializedData':        0.0380,
    'DllCharacteristics':           0.0343,
    'DirectoryEntryExport':         0.0161,
    'ImageDirectoryEntryExport':    0.0106,
    'CheckSum':                     0.0174,
    'DirectoryEntryImportSize':     0.0257,
    'SectionMaxChar':               0.0250,
    'MajorImageVersion':            0.0107,
    'AddressOfEntryPoint':          0.0147,
    'SectionMinEntropy':            0.0102,
    'SizeOfHeaders':                0.0157,
    'SectionMinVirtualsize':        0.0076,
}

# ── Rules that flag a feature as suspicious ──────────────────────────────────
SUSPICIOUS_RULES = {
    'SectionMinEntropy': {
        'check':  lambda v: v >= 7.0,
        'label':  'High section entropy — likely packed or encrypted',
    },
    'CheckSum': {
        'check':  lambda v: v == 0,
        'label':  'Zero checksum — file may be unsigned or tampered',
    },
    'DirectoryEntryExport': {
        'check':  lambda v: v == 1,
        'label':  'Export directory present — unusual for a plain .exe',
    },
    'SizeOfStackReserve': {
        'check':  lambda v: v >= 4_194_304,
        'label':  'Very large stack reservation — atypical behaviour',
    },
    'DllCharacteristics': {
        'check':  lambda v: v == 0,
        'label':  'No DLL characteristics — ASLR/DEP/NX protections disabled',
    },
    'ImageDirectoryEntryExport': {
        'check':  lambda v: v > 0,
        'label':  'Non-zero export directory size',
    },
    'SizeOfInitializedData': {
        'check':  lambda v: v >= 10_485_760,
        'label':  'Very large initialized data segment (>10 MB)',
    },
    'AddressOfEntryPoint': {
        'check':  lambda v: v == 0,
        'label':  'Entry point at address zero — highly suspicious',
    },
    'Subsystem': {
        'check':  lambda v: v not in (1, 2, 3),   # Native, GUI, Console
        'label':  'Unusual subsystem value (not Native/GUI/Console)',
    },
    'MajorLinkerVersion': {
        'check':  lambda v: v == 0,
        'label':  'Linker version is zero — may indicate custom/obfuscated build',
    },
}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for x in range(256):
        p_x = data.count(bytes([x])) / length
        if p_x > 0:
            entropy -= p_x * math.log2(p_x)
    return entropy


def extract_features(file_path: str) -> pd.DataFrame:
    pe = pefile.PE(file_path)

    features = {
        'MajorLinkerVersion':          pe.OPTIONAL_HEADER.MajorLinkerVersion,
        'MinorOperatingSystemVersion': pe.OPTIONAL_HEADER.MinorOperatingSystemVersion,
        'MajorSubsystemVersion':       pe.OPTIONAL_HEADER.MajorSubsystemVersion,
        'SizeOfStackReserve':          pe.OPTIONAL_HEADER.SizeOfStackReserve,
        'TimeDateStamp':               pe.FILE_HEADER.TimeDateStamp,
        'MajorOperatingSystemVersion': pe.OPTIONAL_HEADER.MajorOperatingSystemVersion,
        'Characteristics':             pe.FILE_HEADER.Characteristics,
        'ImageBase':                   pe.OPTIONAL_HEADER.ImageBase,
        'Subsystem':                   pe.OPTIONAL_HEADER.Subsystem,
        'MinorImageVersion':           pe.OPTIONAL_HEADER.MinorImageVersion,
        'MinorSubsystemVersion':       pe.OPTIONAL_HEADER.MinorSubsystemVersion,
        'SizeOfInitializedData':       pe.OPTIONAL_HEADER.SizeOfInitializedData,
        'DllCharacteristics':          pe.OPTIONAL_HEADER.DllCharacteristics,
        'DirectoryEntryExport':        1 if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT') else 0,
        'ImageDirectoryEntryExport':   pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].Size
                                           if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT') else 0,
        'CheckSum':                    pe.OPTIONAL_HEADER.CheckSum,
        'DirectoryEntryImportSize':    pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size
                                           if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') else 0,
        'SectionMaxChar':              len(pe.sections),
        'MajorImageVersion':           pe.OPTIONAL_HEADER.MajorImageVersion,
        'AddressOfEntryPoint':         pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        'SectionMinEntropy':           0.0,
        'SizeOfHeaders':               pe.OPTIONAL_HEADER.SizeOfHeaders,
        'SectionMinVirtualsize':       0,
    }

    if pe.sections:
        entropies     = [calculate_entropy(s.get_data()) for s in pe.sections]
        virtual_sizes = [s.Misc_VirtualSize for s in pe.sections]
        features['SectionMinEntropy']      = min(entropies)
        features['SectionMinVirtualsize']  = min(virtual_sizes)

    return pd.DataFrame([features])


def get_suspicious_flags(features_dict: dict) -> list:
    """
    Returns all suspicious indicators found in extracted PE features.
    Always runs — even for clean files — so the UI always shows the analysis.
    """
    flags = []
    for feat, rule in SUSPICIOUS_RULES.items():
        val = features_dict.get(feat)
        if val is None:
            continue
        try:
            if rule['check'](val):
                flags.append({
                    'feature':    feat,
                    'value':      val,
                    'label':      rule['label'],
                    'importance': round(FEATURE_IMPORTANCES.get(feat, 0) * 100, 1),
                })
        except Exception:
            pass

    return sorted(flags, key=lambda x: -x['importance'])


def compute_suspicious_score(features_dict: dict) -> float:
    """
    Weighted suspicious score 0-100 based on flagged features.
    Always computed — returns 0 if nothing is suspicious.
    """
    flags          = get_suspicious_flags(features_dict)
    total_weight   = sum(FEATURE_IMPORTANCES.values())
    flagged_weight = sum(FEATURE_IMPORTANCES.get(f['feature'], 0) for f in flags)
    return round((flagged_weight / total_weight) * 100, 1)
