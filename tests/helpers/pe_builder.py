"""Deterministic minimal PE binary builder for PackerScope tests.

Builds valid 32-bit (PE32) or 64-bit (PE32+) Windows Portable Executable
byte buffers that parse cleanly with ``pefile.PE(data=..., fast_load=False)``.
Supports custom section names/data/characteristics, entry-point stub bytes,
a real import directory table (ILT/IAT/hint-name/DLL names), a minimal base
relocation block, custom timestamps, and trailing overlays.
"""

from __future__ import annotations

import struct
from typing import Any


def _align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def _build_import_section_data(
    imports: dict[str, list[str]] | list[tuple[str, list[str]]],
    section_rva: int,
    is_64bit: bool = False,
) -> tuple[bytes, int]:
    """Construct a valid IMAGE_IMPORT_DESCRIPTOR table + thunks + strings.

    Returns:
        Tuple of (raw_section_bytes, import_dir_size).
    """
    items = list(imports.items()) if isinstance(imports, dict) else list(imports)
    if not items:
        return b"", 0

    ptr_size = 8 if is_64bit else 4
    ptr_fmt = "<Q" if is_64bit else "<I"

    num_dlls = len(items)
    # Descriptor array: (num_dlls + 1) * 20 bytes
    desc_table_size = (num_dlls + 1) * 20

    # Calculate thunk table sizes (ILT and IAT for each DLL)
    # Each DLL has (len(funcs) + 1) * ptr_size for ILT, and same for IAT
    total_funcs_plus_null = sum(len(funcs) + 1 for _, funcs in items)
    ilt_offset = _align(desc_table_size, 8)
    iat_offset = ilt_offset + total_funcs_plus_null * ptr_size
    strings_offset = iat_offset + total_funcs_plus_null * ptr_size

    string_blob = bytearray()

    def add_string(s: str) -> int:
        rva = section_rva + strings_offset + len(string_blob)
        encoded = s.encode("ascii", errors="replace") + b"\x00"
        if len(encoded) % 2 != 0:
            encoded += b"\x00"
        string_blob.extend(encoded)
        return rva

    def add_hint_name(func_name: str) -> int:
        rva = section_rva + strings_offset + len(string_blob)
        encoded = struct.pack("<H", 0) + func_name.encode("ascii", errors="replace") + b"\x00"
        if len(encoded) % 2 != 0:
            encoded += b"\x00"
        string_blob.extend(encoded)
        return rva

    descriptors = bytearray()
    ilt_bytes = bytearray()
    iat_bytes = bytearray()

    cur_ilt_rva = section_rva + ilt_offset
    cur_iat_rva = section_rva + iat_offset

    for dll_name, funcs in items:
        dll_name_rva = add_string(dll_name)
        this_ilt_rva = cur_ilt_rva
        this_iat_rva = cur_iat_rva

        for fn in funcs:
            hn_rva = add_hint_name(fn)
            thunk = struct.pack(ptr_fmt, hn_rva)
            ilt_bytes.extend(thunk)
            iat_bytes.extend(thunk)
            cur_ilt_rva += ptr_size
            cur_iat_rva += ptr_size

        # Null terminator thunk
        null_thunk = struct.pack(ptr_fmt, 0)
        ilt_bytes.extend(null_thunk)
        iat_bytes.extend(null_thunk)
        cur_ilt_rva += ptr_size
        cur_iat_rva += ptr_size

        # IMAGE_IMPORT_DESCRIPTOR (20 bytes):
        # OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
        descriptors.extend(
            struct.pack(
                "<IIIII",
                this_ilt_rva,
                0,
                0,
                dll_name_rva,
                this_iat_rva,
            )
        )

    # Null terminator descriptor
    descriptors.extend(b"\x00" * 20)

    out = bytearray(strings_offset + len(string_blob))
    out[: len(descriptors)] = descriptors
    out[ilt_offset : ilt_offset + len(ilt_bytes)] = ilt_bytes
    out[iat_offset : iat_offset + len(iat_bytes)] = iat_bytes
    out[strings_offset : strings_offset + len(string_blob)] = string_blob

    return bytes(out), desc_table_size


def _build_reloc_section_data(page_rva: int = 0x1000) -> bytes:
    """Build a minimal valid 12-byte base relocation block."""
    # VirtualAddress (4B), SizeOfBlock (4B = 12), 2 entries of 2B each (IMAGE_REL_BASED_HIGHLOW + padding)
    entry1 = (3 << 12) | 0x0010  # IMAGE_REL_BASED_HIGHLOW at offset 0x10
    entry2 = 0  # IMAGE_REL_BASED_ABSOLUTE padding
    return struct.pack("<IIHH", page_rva, 12, entry1, entry2)


def build_minimal_pe(
    section_names: list[str] | None = None,
    *,
    sections: list[dict[str, Any]] | None = None,
    ep_bytes: bytes | None = None,
    ep_offset: int | None = None,
    ep_rva: int | None = None,
    ep_section_index: int = 0,
    imports: dict[str, list[str]] | list[tuple[str, list[str]]] | None = None,
    overlay: bytes = b"",
    timestamp: int = 0x65000000,
    is_dll: bool = False,
    is_64bit: bool = False,
    has_relocations: bool = True,
    has_debug: bool = False,
    section_alignment: int = 0x1000,
    file_alignment: int = 0x200,
    image_base: int = 0x00400000,
    e_lfanew: int = 0x40,
) -> bytes:
    """Build a minimal, structurally valid PE binary in memory.

    Args:
        section_names: List of section names to create (default ``[".text"]``).
            Ignored if *sections* is provided explicitly.
        sections: Optional list of dicts with keys ``name``, ``data``,
            ``vsize``, ``rsize``, ``chars``.
        ep_bytes: Bytes to place at the entry point inside the target section.
            Defaults to a benign clean function prologue + varied code bytes.
        ep_offset: Optional offset within the EP section where ``ep_bytes`` starts.
        ep_rva: Explicit ``AddressOfEntryPoint`` RVA override.
        ep_section_index: Which section contains the entry point (default ``0``).
        imports: Optional mapping ``{dll_name: [func1, func2, ...]}`` to embed as
            a valid ``.idata`` import directory. If ``None``, embeds a normal
            default import table (35 functions across 2 DLLs) unless ``sections``
            explicitly specifies custom sections. Pass ``{}`` for zero imports.
        overlay: Trailing bytes appended after the last section.
        timestamp: COFF ``TimeDateStamp`` (default: valid 2023 UTC timestamp).
        is_dll: Set ``IMAGE_FILE_DLL`` characteristic flag.
        is_64bit: Build a PE32+ (AMD64) binary instead of PE32 (I386).
        has_relocations: Include a minimal valid ``.reloc`` section & directory.
        has_debug: Include a minimal debug directory entry.
        section_alignment: OptionalHeader ``SectionAlignment`` (default ``0x1000``).
        file_alignment: OptionalHeader ``FileAlignment`` (default ``0x200``).
        image_base: OptionalHeader ``ImageBase`` (default ``0x00400000``).
        e_lfanew: Offset from start of file to ``PE\\0\\0`` signature (default ``0x40``).

    Returns:
        Complete PE binary as ``bytes``.
    """
    # Default benign code payload with moderate (~4.8) entropy so clean binaries
    # behave like normal compiled code rather than zero-filled buffers.
    default_code_pattern = (
        b"\x55\x8b\xec\x83\xec\x10\x53\x56\x57\x33\xc0\x89\x45\xfc"
        b"\x8b\x4d\x08\x85\xc9\x74\x0c\x8b\x11\x03\xd0\x89\x55\xf8"
        b"\x83\xc0\x01\xeb\x06\xb8\x01\x00\x00\x00\x5f\x5e\x5b\x8b"
        b"\xe5\x5d\xc3\x90\x90\x90"
    )
    default_code = (default_code_pattern * 22)[:1024]

    if ep_bytes is None:
        ep_bytes = b"\x55\x8b\xec\x83\xec\x10\x53\x56\x57\x33\xc0\x5f\x5e\x5b\x8b\xe5\x5d\xc3"

    # Prepare section specifications
    sec_specs: list[dict[str, Any]] = []
    if sections is not None:
        for s in sections:
            sec_specs.append(dict(s))
    else:
        names = section_names if section_names is not None else [".text", ".rdata"]
        for idx, name in enumerate(names):
            if idx == 0:
                sec_specs.append(
                    {
                        "name": name,
                        "data": bytearray(default_code),
                        "chars": 0x60000020,  # CNT_CODE | MEM_EXECUTE | MEM_READ
                    }
                )
            else:
                rdata = (b"Hello from PackerScope clean binary fixture! " * 12)[:512]
                sec_specs.append(
                    {
                        "name": name,
                        "data": bytearray(rdata),
                        "chars": 0x40000040,  # CNT_INITIALIZED_DATA | MEM_READ
                    }
                )

    # Default imports when not explicitly overridden and not building raw custom sections
    if imports is None and sections is None and section_names is None:
        imports = {
            "KERNEL32.dll": [f"GetSystemInfo_{i}" for i in range(20)],
            "USER32.dll": [f"MessageBoxA_{i}" for i in range(15)],
        }

    # Place ep_bytes into ep_section_index
    if sec_specs and 0 <= ep_section_index < len(sec_specs):
        target_sec = sec_specs[ep_section_index]
        buf = bytearray(target_sec.get("data", default_code))
        in_sec_off = ep_offset if ep_offset is not None else 0
        if len(buf) < in_sec_off + len(ep_bytes):
            buf.extend(b"\x90" * (in_sec_off + len(ep_bytes) - len(buf)))
        buf[in_sec_off : in_sec_off + len(ep_bytes)] = ep_bytes
        target_sec["data"] = bytes(buf)

    # Calculate RVAs for sections
    va_stride = max(section_alignment, 0x1000)
    cur_rva = va_stride
    for spec in sec_specs:
        raw_bytes = bytes(spec.get("data", b""))
        vsize = spec.get("vsize", max(len(raw_bytes), 0x200))
        spec["rva"] = spec.get("rva", cur_rva)
        spec["vsize"] = vsize
        cur_rva = _align(spec["rva"] + max(vsize, len(raw_bytes), 1), va_stride)

    # Optional import section
    import_dir_rva = 0
    import_dir_size = 0
    if imports:
        idata_rva = cur_rva
        idata_bytes, import_dir_size = _build_import_section_data(
            imports, section_rva=idata_rva, is_64bit=is_64bit
        )
        if idata_bytes:
            import_dir_rva = idata_rva
            sec_specs.append(
                {
                    "name": ".idata",
                    "data": idata_bytes,
                    "rva": idata_rva,
                    "vsize": len(idata_bytes),
                    "chars": 0x40000040,  # CNT_INITIALIZED_DATA | MEM_READ
                }
            )
            cur_rva = _align(idata_rva + len(idata_bytes), va_stride)

    # Optional relocation section
    reloc_dir_rva = 0
    reloc_dir_size = 0
    if has_relocations:
        reloc_rva = cur_rva
        reloc_bytes = _build_reloc_section_data(page_rva=0x1000)
        reloc_dir_rva = reloc_rva
        reloc_dir_size = len(reloc_bytes)
        sec_specs.append(
            {
                "name": ".reloc",
                "data": reloc_bytes,
                "rva": reloc_rva,
                "vsize": len(reloc_bytes),
                "chars": 0x42000040,  # CNT_INITIALIZED_DATA | MEM_DISCARDABLE | MEM_READ
            }
        )
        cur_rva = _align(reloc_rva + len(reloc_bytes), va_stride)

    # Optional debug directory (28 bytes IMAGE_DEBUG_DIRECTORY inside .rdata/.debug)
    debug_dir_rva = 0
    debug_dir_size = 0
    if has_debug:
        dbg_rva = cur_rva
        dbg_bytes = (
            struct.pack("<IIHHIIII", 0, timestamp, 0, 0, 2, 0x10, 0, 0) + b"RSDS" + b"\x00" * 12
        )
        debug_dir_rva = dbg_rva
        debug_dir_size = 28
        sec_specs.append(
            {
                "name": ".debug",
                "data": dbg_bytes,
                "rva": dbg_rva,
                "vsize": len(dbg_bytes),
                "chars": 0x40000040,
            }
        )
        cur_rva = _align(dbg_rva + len(dbg_bytes), va_stride)

    num_sections = len(sec_specs)
    opt_header_size = 240 if is_64bit else 224
    raw_headers_len = e_lfanew + 4 + 20 + opt_header_size + num_sections * 40
    size_of_headers = _align(raw_headers_len, max(file_alignment, 0x200))

    # Assign raw offsets & sizes
    cur_raw_offset = size_of_headers
    for spec in sec_specs:
        raw_bytes = bytes(spec.get("data", b""))
        if "rsize" in spec:
            rsize = spec["rsize"]
        elif len(raw_bytes) == 0:
            rsize = 0
        else:
            rsize = _align(len(raw_bytes), max(file_alignment, 0x200))
        spec["raw_offset"] = cur_raw_offset
        spec["rsize"] = rsize
        padded = raw_bytes.ljust(rsize, b"\x00")[:rsize]
        spec["padded_data"] = padded
        cur_raw_offset += rsize

    size_of_image = _align(cur_rva, va_stride)

    # Entry point RVA
    if ep_rva is None:
        if sec_specs and 0 <= ep_section_index < len(sec_specs):
            ep_rva = sec_specs[ep_section_index]["rva"] + (ep_offset or 0)
        else:
            ep_rva = 0x1000

    # DOS Header (64 bytes minimum, e_lfanew at 0x3C)
    dos_header = bytearray(max(e_lfanew, 0x40))
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, e_lfanew)

    # COFF File Header (20 bytes)
    machine = 0x8664 if is_64bit else 0x014C
    characteristics = 0x0002 | (0x0020 if is_64bit else 0x0100)
    if is_dll:
        characteristics |= 0x2000
    coff_header = struct.pack(
        "<HHIIIHH",
        machine,
        num_sections,
        timestamp,
        0,
        0,
        opt_header_size,
        characteristics,
    )

    # Data directories (16 entries x 8 bytes = 128 bytes)
    data_dirs = bytearray(128)
    # Index 1: Import Table
    if import_dir_rva:
        struct.pack_into("<II", data_dirs, 1 * 8, import_dir_rva, import_dir_size)
    # Index 5: Base Relocation Table
    if reloc_dir_rva:
        struct.pack_into("<II", data_dirs, 5 * 8, reloc_dir_rva, reloc_dir_size)
    # Index 6: Debug Directory
    if debug_dir_rva:
        struct.pack_into("<II", data_dirs, 6 * 8, debug_dir_rva, debug_dir_size)

    size_of_code = sec_specs[0]["rsize"] if sec_specs else 0x200
    base_of_code = sec_specs[0]["rva"] if sec_specs else 0x1000

    if is_64bit:
        # PE32+ Optional Header (112 bytes standard+windows + 128 bytes data dirs = 240)
        opt_header = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x020B,  # Magic (PE32+)
            14,  # MajorLinkerVersion
            0,  # MinorLinkerVersion
            size_of_code,
            0x200,  # SizeOfInitializedData
            0,  # SizeOfUninitializedData
            ep_rva,
            base_of_code,
            image_base,
            section_alignment,
            file_alignment,
            6,
            0,  # OS Version
            0,
            0,  # Image Version
            6,
            0,  # Subsystem Version
            0,  # Win32VersionValue
            size_of_image,
            size_of_headers,
            0,  # CheckSum
            3,  # Subsystem (WINDOWS_CUI)
            0x8160,  # DllCharacteristics
            0x100000,  # SizeOfStackReserve
            0x1000,  # SizeOfStackCommit
            0x100000,  # SizeOfHeapReserve
            0x1000,  # SizeOfHeapCommit
            0,  # LoaderFlags
            16,  # NumberOfRvaAndSizes
        ) + bytes(data_dirs)
    else:
        # PE32 Optional Header (96 bytes standard+windows + 128 bytes data dirs = 224)
        base_of_data = sec_specs[1]["rva"] if len(sec_specs) > 1 else base_of_code
        opt_header = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x010B,  # Magic (PE32)
            14,  # MajorLinkerVersion
            0,  # MinorLinkerVersion
            size_of_code,
            0x200,  # SizeOfInitializedData
            0,  # SizeOfUninitializedData
            ep_rva,
            base_of_code,
            base_of_data,
            image_base,
            section_alignment,
            file_alignment,
            6,
            0,  # OS Version
            0,
            0,  # Image Version
            6,
            0,  # Subsystem Version
            0,  # Win32VersionValue
            size_of_image,
            size_of_headers,
            0,  # CheckSum
            3,  # Subsystem (WINDOWS_CUI)
            0x8140,  # DllCharacteristics
            0x100000,  # SizeOfStackReserve
            0x1000,  # SizeOfStackCommit
            0x100000,  # SizeOfHeapReserve
            0x1000,  # SizeOfHeapCommit
            0,  # LoaderFlags
            16,  # NumberOfRvaAndSizes
        ) + bytes(data_dirs)

    # Section Headers (40 bytes each)
    sec_headers = bytearray()
    for spec in sec_specs:
        raw_name = spec["name"].encode("utf-8", errors="replace")[:8].ljust(8, b"\x00")
        sec_headers.extend(
            struct.pack(
                "<8sIIIIIIHHI",
                raw_name,
                spec["vsize"],
                spec["rva"],
                spec["rsize"],
                spec["raw_offset"],
                0,  # PointerToRelocations
                0,  # PointerToLinenumbers
                0,  # NumberOfRelocations
                0,  # NumberOfLinenumbers
                spec.get("chars", 0x60000020),
            )
        )

    header_blob = bytes(dos_header) + b"PE\x00\x00" + coff_header + opt_header + bytes(sec_headers)
    full_image = bytearray(header_blob.ljust(size_of_headers, b"\x00"))
    for spec in sec_specs:
        full_image.extend(spec["padded_data"])
    if overlay:
        full_image.extend(overlay)

    return bytes(full_image)
