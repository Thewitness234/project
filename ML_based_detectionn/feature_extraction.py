import pefile
import pandas as pd
import math
import time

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

# ── Suspicious detection rules ───────────────────────────────────────────────
# Each rule: check(value) -> True means SUSPICIOUS
SUSPICIOUS_RULES = [

    # ── Timestamp anomalies ──────────────────────────────────────────────────
    {
        'feature': 'TimeDateStamp',
        'check':   lambda v: v < 946684800,   # before year 2000
        'label':   'Compilation timestamp predates year 2000 — likely spoofed',
        'detail':  lambda v: f"Claims compiled: {_ts(v)}"
    },
    {
        'feature': 'TimeDateStamp',
        'check':   lambda v: v > int(time.time()) + 86400,  # future date
        'label':   'Compilation timestamp is set in the future — tampered header',
        'detail':  lambda v: f"Future date: {_ts(v)}"
    },

    # ── Entropy / packing ────────────────────────────────────────────────────
    {
        'feature': 'SectionMinEntropy',
        'check':   lambda v: v >= 6.5,
        'label':   'High section entropy — file may be packed or encrypted',
        'detail':  lambda v: f"Entropy: {v:.3f} (normal < 6.5)"
    },

    # ── Checksum ─────────────────────────────────────────────────────────────
    {
        'feature': 'CheckSum',
        'check':   lambda v: v == 0,
        'label':   'Zero PE checksum — file is unsigned or header was tampered',
        'detail':  lambda v: "CheckSum = 0"
    },

    # ── Security mitigations disabled ────────────────────────────────────────
    {
        'feature': 'DllCharacteristics',
        'check':   lambda v: v == 0,
        'label':   'DllCharacteristics = 0: ASLR, DEP and NX protections all disabled',
        'detail':  lambda v: "No security flags set"
    },
    {
        'feature': 'DllCharacteristics',
        'check':   lambda v: 0 < v < 64,    # some bits set but ASLR(0x40) missing
        'label':   'ASLR not enabled in DllCharacteristics — reduced exploit protection',
        'detail':  lambda v: f"DllCharacteristics = 0x{int(v):04X} (ASLR bit 0x0040 absent)"
    },

    # ── Subsystem anomalies ──────────────────────────────────────────────────
    {
        'feature': 'Subsystem',
        'check':   lambda v: v not in (1, 2, 3, 9),  # Native, GUI, Console, CE-GUI
        'label':   'Unusual PE subsystem value (not Native / GUI / Console)',
        'detail':  lambda v: f"Subsystem = {int(v)}"
    },

    # ── OS version anomalies ─────────────────────────────────────────────────
    {
        'feature': 'MajorSubsystemVersion',
        'check':   lambda v: v <= 3,
        'label':   'Very old subsystem version (≤3) — targets Windows 3.x / NT 3.x era',
        'detail':  lambda v: f"MajorSubsystemVersion = {int(v)}"
    },
    {
        'feature': 'MajorSubsystemVersion',
        'check':   lambda v: v == 4,
        'label':   'Subsystem version 4 (Windows 95/NT4 era) in a modern executable',
        'detail':  lambda v: "MajorSubsystemVersion = 4"
    },
    {
        'feature': 'MinorOperatingSystemVersion',
        'check':   lambda v: v == 0 and True,   # flag when 0; very common in malware
        'label':   'MinorOperatingSystemVersion = 0 — atypical for modern PE files',
        'detail':  lambda v: "MinorOperatingSystemVersion = 0"
    },
    {
        'feature': 'MajorOperatingSystemVersion',
        'check':   lambda v: v <= 4,
        'label':   'Targets a very old OS version (≤4 = Win95/NT4) — suspicious for modern software',
        'detail':  lambda v: f"MajorOperatingSystemVersion = {int(v)}"
    },

    # ── Linker version ───────────────────────────────────────────────────────
    {
        'feature': 'MajorLinkerVersion',
        'check':   lambda v: v == 0,
        'label':   'Linker version is zero — custom or obfuscated build tool',
        'detail':  lambda v: "MajorLinkerVersion = 0"
    },
    {
        'feature': 'MajorLinkerVersion',
        'check':   lambda v: 0 < v <= 2,
        'label':   'Very old linker version (≤2) — uncommon in modern legitimate software',
        'detail':  lambda v: f"MajorLinkerVersion = {int(v)}"
    },

    # ── Stack & memory ───────────────────────────────────────────────────────
    {
        'feature': 'SizeOfStackReserve',
        'check':   lambda v: v >= 1_048_576,   # >= 1 MB
        'label':   'Stack reserve ≥ 1 MB — larger than typical legitimate executables',
        'detail':  lambda v: f"SizeOfStackReserve = {int(v):,} bytes ({int(v)//1024} KB)"
    },

    # ── Export directory ─────────────────────────────────────────────────────
    {
        'feature': 'DirectoryEntryExport',
        'check':   lambda v: v == 1,
        'label':   'Export directory present — unusual for a plain executable (.exe)',
        'detail':  lambda v: "Has DIRECTORY_ENTRY_EXPORT"
    },
    {
        'feature': 'ImageDirectoryEntryExport',
        'check':   lambda v: v > 0,
        'label':   'Non-zero export directory size',
        'detail':  lambda v: f"Export dir size = {int(v)}"
    },

    # ── Entry point ──────────────────────────────────────────────────────────
    {
        'feature': 'AddressOfEntryPoint',
        'check':   lambda v: v == 0,
        'label':   'Entry point at address 0x00000000 — highly suspicious',
        'detail':  lambda v: "AddressOfEntryPoint = 0"
    },

    # ── Sections ─────────────────────────────────────────────────────────────
    {
        'feature': 'SectionMaxChar',
        'check':   lambda v: v > 8,
        'label':   'Unusually high number of PE sections (>8)',
        'detail':  lambda v: f"{int(v)} sections found"
    },
    {
        'feature': 'SectionMinVirtualsize',
        'check':   lambda v: 0 < v < 512,
        'label':   'At least one section has very small virtual size (<512 bytes)',
        'detail':  lambda v: f"Min virtual size = {int(v)} bytes"
    },

    # ── Image base ───────────────────────────────────────────────────────────
    {
        'feature': 'ImageBase',
        'check':   lambda v: v == 0x1000000,   # 0x01000000 — common in malware
        'label':   'ImageBase = 0x01000000 — non-standard base address often used by malware',
        'detail':  lambda v: f"ImageBase = 0x{int(v):08X}"
    },

    # ── Initialized data ─────────────────────────────────────────────────────
    {
        'feature': 'SizeOfInitializedData',
        'check':   lambda v: v >= 5_242_880,   # >= 5 MB
        'label':   'Very large initialized data segment (≥5 MB) — may hide payload',
        'detail':  lambda v: f"SizeOfInitializedData = {int(v):,} bytes"
    },
]


def _ts(v):
    """Convert a PE timestamp to a human-readable date string."""
    try:
        import datetime
        return datetime.datetime.utcfromtimestamp(int(v)).strftime('%Y-%m-%d')
    except Exception:
        return str(v)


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
        features['SectionMinEntropy']     = min(entropies)
        features['SectionMinVirtualsize'] = min(virtual_sizes)

    return pd.DataFrame([features])


def get_suspicious_flags(features_dict: dict) -> list:
    """
    Returns all suspicious indicators found in extracted PE features.
    Always runs — even for clean files — so the UI always shows the full analysis.
    """
    flags = []
    seen  = set()   # avoid duplicate feature entries

    for rule in SUSPICIOUS_RULES:
        feat = rule['feature']
        val  = features_dict.get(feat)
        if val is None:
            continue
        try:
            if rule['check'](val):
                key = f"{feat}:{rule['label'][:30]}"
                if key in seen:
                    continue
                seen.add(key)
                detail = rule['detail'](val) if 'detail' in rule else ''
                flags.append({
                    'feature':    feat,
                    'value':      val,
                    'label':      rule['label'],
                    'detail':     detail,
                    'importance': round(FEATURE_IMPORTANCES.get(feat, 0) * 100, 1),
                })
        except Exception:
            pass

    return sorted(flags, key=lambda x: -x['importance'])


def compute_suspicious_score(features_dict: dict) -> float:
    """
    Weighted suspicious score 0–100. Always computed.
    Uses unique features triggered (not total rule count) for the weight sum.
    """
    flags = get_suspicious_flags(features_dict)
    total_weight   = sum(FEATURE_IMPORTANCES.values())
    # sum weight of each unique feature only once
    seen_feats = set()
    flagged_weight = 0.0
    for f in flags:
        if f['feature'] not in seen_feats:
            seen_feats.add(f['feature'])
            flagged_weight += FEATURE_IMPORTANCES.get(f['feature'], 0)
    return round((flagged_weight / total_weight) * 100, 1)
