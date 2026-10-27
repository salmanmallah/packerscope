"""PackerScope constants — thresholds, known signatures, API lists, and default configuration.

This module centralises every magic number, threshold, and lookup table used
across the framework so that detector / unpacker modules never contain
hard-coded literals.
"""

from __future__ import annotations

from typing import Final

# ---------------------------------------------------------------------------
# Section-name → packer mapping
# ---------------------------------------------------------------------------

SUSPICIOUS_SECTION_NAMES: Final[dict[str, list[str]]] = {
    "UPX": ["UPX0", "UPX1", "UPX2", "UPX!", ".UPX0", ".UPX1"],
    "ASPack": [".aspack", ".adata", ".ASPack"],
    "VMProtect": [".vmp0", ".vmp1", ".vmp2", ".VMProtect"],
    "MPRESS": [".MPRESS1", ".MPRESS2"],
    "Themida": [".themida", ".Themida"],
    "PECompact": [".pec", ".pec1", ".pec2", "PEC2"],
    "FSG": [".fsg", "FSG!"],
    "MEW": [".mew", "MEW"],
    "NSPack": [".nsp0", ".nsp1", ".nsp2", "nsp0", "nsp1"],
    "Petite": [".petite"],
    "UPack": [".Upack", ".ByDwing"],
    "Armadillo": [".text1", ".adata", "ADATA"],
    "Enigma": [".enigma1", ".enigma2"],
    "MoleBox": [".mbox", ".mole"],
    "Obsidium": [".obsi"],
}
"""Maps packer family names to their characteristic PE section names."""

# Reverse lookup: section name → set of packer families (built once at import)
SECTION_TO_PACKERS: Final[dict[str, set[str]]] = {}
for _packer, _sections in SUSPICIOUS_SECTION_NAMES.items():
    for _sec in _sections:
        SECTION_TO_PACKERS.setdefault(_sec, set()).add(_packer)

# ---------------------------------------------------------------------------
# Suspicious Win32 / NT API imports
# ---------------------------------------------------------------------------

SUSPICIOUS_APIS: Final[list[str]] = [
    # Dynamic loading (core packer pattern)
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    # Memory manipulation (used by unpackers to decompress into allocated memory)
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtectEx",  # Cross-process variant is much more suspicious
    # Thread / process injection (almost never legitimate in standalone EXEs)
    "CreateRemoteThread",
    "WriteProcessMemory",
    # NT-layer equivalents (only used by advanced packers / injectors)
    "NtProtectVirtualMemory",
    "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory",
    # Decompression / memory copy (used by unpackers)
    "RtlDecompressBuffer",
    # Anti-debug (explicit debugger detection)
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
]
"""Win32 / NT APIs frequently used by packers for dynamic loading, unpacking, and anti-debug.

NOTE: VirtualProtect (single-process) is intentionally excluded — it is called
by the standard GCC/MinGW and MSVC runtimes for exception-handler table setup.
SetUnhandledExceptionFilter, GetTickCount, and QueryPerformanceCounter are also
excluded because they are present in virtually all legitimate compiled programs.
"""

SUSPICIOUS_API_SET: Final[frozenset[str]] = frozenset(SUSPICIOUS_APIS)
"""Frozen set variant for O(1) membership tests."""

# ---------------------------------------------------------------------------
# Detection confidence thresholds
# ---------------------------------------------------------------------------

CONFIDENCE_THRESHOLDS: Final[dict[str, tuple[float, float]]] = {
    "NONE": (0.0, 0.20),
    "LOW": (0.20, 0.40),
    "MEDIUM": (0.40, 0.65),
    "HIGH": (0.65, 0.85),
    "VERY_HIGH": (0.85, 1.0),
}
"""Confidence-level classification for aggregate detection scores (0.0 – 1.0)."""

# ---------------------------------------------------------------------------
# File-processing limits
# ---------------------------------------------------------------------------

MAX_FILE_SIZE: Final[int] = 100 * 1024 * 1024  # 100 MiB
"""Maximum PE file size the framework will process (bytes)."""

DEFAULT_EP_BYTES: Final[int] = 256
"""Number of bytes to read starting at the entry point for signature matching."""

DEFAULT_MAX_WORKERS: Final[int] = 4
"""Default thread-/process-pool size for parallel file scanning."""

# ---------------------------------------------------------------------------
# Misc constants
# ---------------------------------------------------------------------------

SUPPORTED_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".drv",
        ".ocx",
        ".cpl",
        ".efi",
    }
)
"""File extensions treated as potential PE files."""

PE_SIGNATURE: Final[bytes] = b"MZ"
"""DOS header magic bytes for quick pre-validation."""
