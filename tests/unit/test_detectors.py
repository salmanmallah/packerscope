"""Unit tests for PackerScope detectors."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from packerscope.config import Config, EntropyThresholds, HeuristicWeights
from packerscope.context import PEContext
from packerscope.core.enums import DetectionMethod, EntropyClass, PackerType
from packerscope.core.models import (
    DetectionResult,
    EntropyResult,
    ImportAnalysis,
    SectionEntropy,
    SectionInfo,
)
from packerscope.detectors.entropy_detector import EntropyDetector
from packerscope.detectors.entrypoint_detector import EntryPointDetector
from packerscope.detectors.heuristic_detector import HeuristicDetector
from packerscope.detectors.iat_detector import IATDetector
from packerscope.detectors.section_detector import SectionDetector
from packerscope.signatures.peid_parser import PEiDParser
from tests.helpers.pe_builder import build_minimal_pe

# ── Fixtures ───────────────────────────────────────────────────────────────


class MockSection:
    """Mock PE section for testing."""

    def __init__(self, name, vsize, rsize, entropy=5.0, chars=0x60000020):
        self.name = name
        self.virtual_address = 0x1000
        self.virtual_size = vsize
        self.raw_size = rsize
        self.raw_offset = 0x200
        self.characteristics = chars
        self.data = b"\x00" * min(rsize, 256)


class MockImport:
    """Mock import entry."""

    def __init__(self, dll_name, functions):
        self.dll_name = dll_name
        self.functions = functions


class MockPE:
    """Mock PEParser for testing detectors."""

    def __init__(self):
        self.is_valid = True
        self.is_64bit = False
        self.entry_point_rva = 0x1000
        self.entry_point_offset = 0x400
        self._sections = []
        self._imports = []

    @property
    def sections(self):
        return self._sections

    @property
    def imports(self):
        return self._imports

    def entry_point_data(self, size=256):
        return b"\x60\xe8\x00\x00\x00\x00" + b"\x00" * (size - 6)


def make_ctx(sections=None, imports=None, raw_data=None):
    """Create a mock PEContext for testing."""
    ctx = MagicMock()
    ctx.pe = MockPE()
    if sections:
        ctx.pe._sections = sections
    if imports:
        ctx.pe._imports = imports
    ctx.raw_data = raw_data or b"\x00" * 4096
    ctx.sections = []
    ctx.entropy = None
    ctx.imports = None
    ctx.entrypoint = None
    ctx.structure = None
    ctx.detection_results = {}
    ctx.signature_matches = []
    ctx.yara_matches = []
    ctx.verdict = None
    ctx.features = None
    ctx.file_path = Path("test.exe")
    ctx.get_detection = lambda name: ctx.detection_results.get(name)
    ctx.add_signature_match = lambda m: ctx.signature_matches.append(m)
    ctx.add_yara_match = lambda m: ctx.yara_matches.append(m)
    return ctx


# ── Entropy Detector Tests ────────────────────────────────────────────────


class TestEntropyDetector:
    """Tests for EntropyDetector."""

    def test_low_entropy_not_packed(self):
        # Uniform data = 0 entropy
        ctx = make_ctx(
            sections=[MockSection(".text", 4096, 4096)],
            raw_data=b"\x00" * 4096,
        )
        detector = EntropyDetector()
        result = detector.detect(ctx)
        assert not result.is_packed
        assert result.method == DetectionMethod.ENTROPY

    def test_high_entropy_packed(self):
        import os

        high_entropy_data = os.urandom(4096)
        ctx = make_ctx(
            sections=[MockSection(".text", 4096, 4096)],
            raw_data=high_entropy_data,
        )
        # Override section data
        ctx.pe._sections[0].data = high_entropy_data
        detector = EntropyDetector()
        result = detector.detect(ctx)
        assert result.is_packed
        assert result.confidence > 0.5

    def test_entropy_result_stored_in_context(self):
        ctx = make_ctx(
            sections=[MockSection(".text", 4096, 4096)],
            raw_data=b"\x00" * 4096,
        )
        detector = EntropyDetector()
        detector.detect(ctx)
        assert ctx.entropy is not None

    def test_medium_entropy_6_2_not_packed(self, tmp_path: Path):
        """M1: PE section with ~6.2 entropy is classified as MEDIUM and not flagged as packed."""
        # 74 distinct byte values uniformly repeated -> Shannon entropy ~ log2(74) ~= 6.21
        sec_payload = bytes(i % 74 for i in range(4096))
        pe_bytes = build_minimal_pe(
            sections=[{"name": ".text", "data": sec_payload, "chars": 0x60000020}],
            has_relocations=False,
            imports={},
        )
        sample = tmp_path / "med62.exe"
        sample.write_bytes(pe_bytes)

        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = EntropyDetector().detect(ctx)
            assert not result.is_packed
            assert ctx.entropy is not None
            text_sec = ctx.entropy.section_entropies[0]
            assert 6.0 <= text_sec.entropy < 6.5
            assert text_sec.entropy_class is EntropyClass.MEDIUM

    def test_custom_entropy_thresholds(self, tmp_path: Path):
        """M1/M9: EntropyDetector respects custom EntropyThresholds."""
        sec_payload = bytes(i % 74 for i in range(4096))
        pe_bytes = build_minimal_pe(
            sections=[{"name": ".text", "data": sec_payload, "chars": 0x60000020}],
            has_relocations=False,
            imports={},
        )
        sample = tmp_path / "custom_thresh.exe"
        sample.write_bytes(pe_bytes)

        thresholds = EntropyThresholds(low_max=2.0, medium_max=5.0, high_max=6.0)
        with PEContext(
            sample, config=Config(output_dir=tmp_path, entropy_thresholds=thresholds)
        ) as ctx:
            assert ctx.initialize() is True
            result = EntropyDetector().detect(ctx)
            assert result.is_packed
            assert ctx.entropy is not None
            assert ctx.entropy.section_entropies[0].entropy_class is EntropyClass.VERY_HIGH


# ── Section Detector Tests ─────────────────────────────────────────────────


class TestSectionDetector:
    """Tests for SectionDetector."""

    def test_normal_sections_not_packed(self):
        ctx = make_ctx()
        ctx.sections = [
            SectionInfo(
                name=".text",
                virtual_address=0x1000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x200,
                entropy=5.0,
                entropy_class=EntropyClass.MEDIUM,
                is_executable=True,
                is_writable=False,
                is_readable=True,
                is_rwx=False,
                flags=[],
                size_ratio=1.0,
            ),
        ]
        detector = SectionDetector()
        result = detector.detect(ctx)
        assert not result.is_packed

    def test_upx_section_names_detected(self):
        ctx = make_ctx()
        ctx.sections = [
            SectionInfo(
                name="UPX0",
                virtual_address=0x1000,
                virtual_size=65536,
                raw_size=0,
                raw_offset=0x200,
                entropy=0.0,
                entropy_class=EntropyClass.LOW,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=[],
                size_ratio=0.0,
            ),
            SectionInfo(
                name="UPX1",
                virtual_address=0x11000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x400,
                entropy=7.5,
                entropy_class=EntropyClass.VERY_HIGH,
                is_executable=True,
                is_writable=False,
                is_readable=True,
                is_rwx=False,
                flags=[],
                size_ratio=1.0,
            ),
        ]
        detector = SectionDetector()
        result = detector.detect(ctx)
        assert result.is_packed
        assert result.packer_hint == PackerType.UPX

    def test_extra_section_signatures_respected(self, tmp_path: Path):
        """M9: Config.extra_section_signatures maps custom section names to PackerType."""
        pe_bytes = build_minimal_pe(
            sections=[
                {"name": ".text", "data": b"\x55\x8b\xec" * 200, "chars": 0x60000020},
                {"name": ".custpk", "data": b"\x90" * 512, "chars": 0x60000020},
            ]
        )
        sample = tmp_path / "custom_sec.exe"
        sample.write_bytes(pe_bytes)

        cfg = Config(
            output_dir=tmp_path,
            extra_section_signatures={"vmprotect": [".custpk"]},
        )
        with PEContext(sample, config=cfg) as ctx:
            assert ctx.initialize() is True
            result = SectionDetector(extra_section_signatures=cfg.extra_section_signatures).detect(
                ctx
            )
            assert result.is_packed
            assert result.packer_hint == PackerType.VMPROTECT


# ── EntryPoint Detector Tests ─────────────────────────────────────────────


class TestEntryPointDetector:
    """Tests for EntryPointDetector."""

    def test_longest_stub_pattern_pushad_call_wins(self, tmp_path: Path):
        """L1: PUSHAD + CALL (\\x60\\xe8) matches before single-byte PUSHAD (\\x60)."""
        ep_stub = b"\x60\xe8\x00\x00\x00\x00" + b"\x90" * 250
        pe_bytes = build_minimal_pe(ep_bytes=ep_stub)
        sample = tmp_path / "upx_ep.exe"
        sample.write_bytes(pe_bytes)

        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = EntryPointDetector().detect(ctx)
            assert result.is_packed
            assert result.details["stub_type"] == "PUSHAD + CALL (UPX/ASPack-style)"
            assert ctx.entrypoint is not None
            assert ctx.entrypoint.stub_type == "PUSHAD + CALL (UPX/ASPack-style)"
            assert any("PUSHAD + CALL (UPX/ASPack-style)" in r for r in result.reasons)
            assert not any("PUSHAD (common packer prologue)" in r for r in result.reasons)

    def test_config_entry_point_bytes_respected(self, tmp_path: Path):
        """M9: Config(entry_point_bytes=64) limits how many EP bytes EntryPointDetector reads."""
        pe_bytes = build_minimal_pe()
        sample = tmp_path / "ep64.exe"
        sample.write_bytes(pe_bytes)

        cfg = Config(output_dir=tmp_path, entry_point_bytes=64)
        with PEContext(sample, config=cfg) as ctx:
            assert ctx.initialize() is True
            assert ctx.pe is not None
            orig_ep_data = ctx.pe.entry_point_data
            called_sizes: list[int] = []

            def spy_ep_data(size: int = 256) -> bytes:
                called_sizes.append(size)
                return orig_ep_data(size)

            ctx.pe.entry_point_data = spy_ep_data  # type: ignore[method-assign]
            EntryPointDetector().detect(ctx)
            assert called_sizes == [64]


# ── IAT Detector Tests ────────────────────────────────────────────────────


class TestIATDetector:
    """Tests for IATDetector."""

    def test_no_imports_is_packed(self):
        ctx = make_ctx(imports=[])
        detector = IATDetector()
        result = detector.detect(ctx)
        assert result.is_packed
        assert result.confidence >= 0.75

    def test_normal_imports_not_packed(self):
        funcs = [f"func_{i}" for i in range(100)]
        ctx = make_ctx(
            imports=[
                MockImport("kernel32.dll", funcs[:30]),
                MockImport("user32.dll", funcs[30:60]),
                MockImport("advapi32.dll", funcs[60:]),
            ]
        )
        detector = IATDetector()
        result = detector.detect(ctx)
        assert not result.is_packed

    def test_tiny_iat_suspicious(self):
        ctx = make_ctx(
            imports=[
                MockImport("kernel32.dll", ["LoadLibraryA", "GetProcAddress"]),
            ]
        )
        detector = IATDetector()
        result = detector.detect(ctx)
        assert result.is_packed


# ── PEiD Parser Tests ─────────────────────────────────────────────────────


class TestPEiDParser:
    """Tests for PEiD signature database parser."""

    def test_load_existing_database(self):
        db_path = (
            Path(__file__).parent.parent.parent / "packerscope" / "signatures" / "peid_userdb.txt"
        )
        if not db_path.exists():
            pytest.skip("PEiD database not found")
        parser = PEiDParser(db_path)
        sigs = parser.load()
        assert len(sigs) > 30  # We created 45+ signatures

    def test_load_nonexistent_returns_empty(self):
        parser = PEiDParser(Path("/nonexistent/file.txt"))
        sigs = parser.load()
        assert sigs == []

    def test_parse_pattern_basic(self):
        pattern = PEiDParser._parse_pattern("60 E8 00 00 00 00")
        assert pattern == [0x60, 0xE8, 0x00, 0x00, 0x00, 0x00]

    def test_parse_pattern_wildcards(self):
        pattern = PEiDParser._parse_pattern("60 BE ?? ?? ?? ?? 8D")
        assert pattern == [0x60, 0xBE, None, None, None, None, 0x8D]

    def test_parse_pattern_invalid(self):
        pattern = PEiDParser._parse_pattern("ZZ XX")
        assert pattern == []


# ── Heuristic Detector Tests ──────────────────────────────────────────────


class TestHeuristicDetector:
    """Tests for HeuristicDetector."""

    def test_empty_context_not_packed(self):
        ctx = make_ctx()
        ctx.entropy = None
        ctx.imports = None
        ctx.structure = None
        ctx.entrypoint = None
        detector = HeuristicDetector()
        result = detector.detect(ctx)
        # With no data, should have very low confidence
        assert result.confidence < 0.5

    def test_multiple_signals_increase_confidence(self):
        ctx = make_ctx()
        ctx.entropy = EntropyResult(
            whole_file_entropy=7.5,
            whole_file_class=EntropyClass.VERY_HIGH,
            section_entropies=[
                SectionEntropy(
                    name=".text",
                    entropy=7.5,
                    entropy_class=EntropyClass.VERY_HIGH,
                    offset=0,
                    size=4096,
                ),
                SectionEntropy(
                    name=".data",
                    entropy=7.6,
                    entropy_class=EntropyClass.VERY_HIGH,
                    offset=4096,
                    size=4096,
                ),
            ],
            max_section_entropy=7.6,
            min_section_entropy=7.5,
            mean_section_entropy=7.55,
        )
        ctx.sections = [
            SectionInfo(
                name="UPX0",
                virtual_address=0x1000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x200,
                entropy=7.5,
                entropy_class=EntropyClass.VERY_HIGH,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=["MEM_EXECUTE", "MEM_READ", "MEM_WRITE"],
                size_ratio=1.0,
            )
        ]
        ctx.imports = ImportAnalysis(
            total_imports=2,
            dll_count=1,
            api_count=2,
            dlls=["kernel32.dll"],
            suspicious_apis=["VirtualAlloc", "VirtualProtect"],
            has_dynamic_loading=True,
            anomaly_score=0.9,
            imports=[],
        )
        ctx.structure = None
        ctx.entrypoint = None
        ctx.detection_results = {
            "sections": DetectionResult(
                detector_name="sections",
                method=DetectionMethod.SECTION_ANALYSIS,
                is_packed=True,
                packer_hint=PackerType.UPX,
                confidence=0.9,
                reasons=["Known packer section UPX0"],
            ),
            "iat": DetectionResult(
                detector_name="iat",
                method=DetectionMethod.IAT_ANALYSIS,
                is_packed=True,
                confidence=0.8,
                reasons=["Tiny IAT"],
            ),
        }

        detector = HeuristicDetector()
        result = detector.detect(ctx)
        assert result.is_packed
        assert result.confidence >= 0.40

    def test_single_signal_normalized_against_max_score(self):
        """H5: A single RWX section signal normalizes against max_score (never 1.0)."""
        ctx = make_ctx()
        ctx.sections = [
            SectionInfo(
                name=".text",
                virtual_address=0x1000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x200,
                entropy=4.5,
                entropy_class=EntropyClass.MEDIUM,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=["MEM_EXECUTE", "MEM_READ", "MEM_WRITE"],
                size_ratio=1.0,
            )
        ]
        weights = HeuristicWeights()
        detector = HeuristicDetector(weights=weights)
        result = detector.detect(ctx)
        # Availability-aware normalization: only the section-derived channels
        # are available in this minimal context (no entropy/imports/entrypoint/
        # structure/yara/signature channels), so the denominator excludes
        # their weights.
        available_max = (
            weights.suspicious_section_names
            + weights.known_packer_sections
            + weights.rwx_sections
            + weights.compressed_resources
        )
        assert result.details["max_score"] == pytest.approx(available_max)
        expected = weights.rwx_sections / available_max
        assert abs(result.confidence - expected) < 1e-6
        assert result.confidence < 1.0
        assert not result.is_packed

    def test_custom_heuristic_weights_respected(self):
        """H5/M9: Passing custom HeuristicWeights changes normalized confidence."""
        ctx = make_ctx()
        ctx.sections = [
            SectionInfo(
                name=".text",
                virtual_address=0x1000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x200,
                entropy=4.5,
                entropy_class=EntropyClass.MEDIUM,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=["MEM_EXECUTE", "MEM_READ", "MEM_WRITE"],
                size_ratio=1.0,
            )
        ]
        custom_weights = HeuristicWeights(rwx_sections=120)
        detector = HeuristicDetector(weights=custom_weights)
        result = detector.detect(ctx)
        # Availability-aware denominator for this minimal context (sections only)
        available_max = (
            custom_weights.suspicious_section_names
            + custom_weights.known_packer_sections
            + custom_weights.rwx_sections
            + custom_weights.compressed_resources
        )
        assert result.details["max_score"] == pytest.approx(available_max)
        assert abs(result.confidence - (120 / available_max)) < 1e-6
        assert result.confidence > HeuristicWeights().rwx_sections / HeuristicWeights().max_score

    def test_compressed_resources_signal_scored(self, tmp_path: Path):
        """H5: High-entropy .rsrc section (>1024B) adds weights.compressed_resources."""
        pe_bytes = build_minimal_pe(
            sections=[
                {"name": ".text", "data": b"\x55\x8b\xec" * 200, "chars": 0x60000020},
                {"name": ".rsrc", "data": os.urandom(2048), "chars": 0x40000040},
            ]
        )
        sample = tmp_path / "rsrc_high.exe"
        sample.write_bytes(pe_bytes)

        weights = HeuristicWeights()
        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = HeuristicDetector(weights=weights).detect(ctx)
            assert result.details["raw_score"] == weights.compressed_resources
            assert any("Compressed" in r and ".rsrc" in r for r in result.reasons)

    def test_clean_pe_heuristic_packer_hint_is_none(self, tmp_path: Path):
        """L6: Clean PE produces not is_packed and packer_hint == PackerType.NONE."""
        sample = tmp_path / "clean.exe"
        sample.write_bytes(build_minimal_pe())

        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = HeuristicDetector().detect(ctx)
            assert not result.is_packed
            assert result.packer_hint == PackerType.NONE
            assert ctx.verdict is not None
            assert ctx.verdict.packer == PackerType.NONE


# ── IAT Detector Clean-Binary Guard Tests ─────────────────────────────────


class TestIATDetectorCleanBinaryGuard:
    """Verify that minimal legitimate binaries are not falsely flagged."""

    def _make_clean_ctx(self, total_imports: int = 8):
        """Context that looks like a small clean C program."""
        ctx = make_ctx()
        # Standard clean section names only
        from packerscope.core.enums import EntropyClass
        from packerscope.core.models import EntropyResult, SectionEntropy

        ctx.sections = [
            SectionInfo(
                name=".text",
                virtual_address=0x1000,
                virtual_size=4096,
                raw_size=4096,
                raw_offset=0x400,
                entropy=3.5,
                entropy_class=EntropyClass.LOW,
                is_executable=True,
                is_writable=False,
                is_readable=True,
                is_rwx=False,
                flags=["CNT_CODE", "MEM_EXECUTE", "MEM_READ"],
                size_ratio=1.0,
            ),
            SectionInfo(
                name=".data",
                virtual_address=0x2000,
                virtual_size=512,
                raw_size=512,
                raw_offset=0x1400,
                entropy=2.0,
                entropy_class=EntropyClass.LOW,
                is_executable=False,
                is_writable=True,
                is_readable=True,
                is_rwx=False,
                flags=["CNT_INITIALIZED_DATA", "MEM_READ", "MEM_WRITE"],
                size_ratio=1.0,
            ),
        ]
        ctx.entropy = EntropyResult(
            whole_file_entropy=3.2,
            whole_file_class=EntropyClass.LOW,
            section_entropies=[
                SectionEntropy(
                    name=".text",
                    entropy=3.5,
                    entropy_class=EntropyClass.LOW,
                    offset=0x400,
                    size=4096,
                ),
                SectionEntropy(
                    name=".data",
                    entropy=2.0,
                    entropy_class=EntropyClass.LOW,
                    offset=0x1400,
                    size=512,
                ),
            ],
            max_section_entropy=3.5,
            min_section_entropy=2.0,
            mean_section_entropy=2.75,
        )
        # Simulate a small but legitimate import set
        fns = [f"Func{i}" for i in range(total_imports)]
        ctx.pe._imports = [MockImport("kernel32.dll", fns[:5]), MockImport("user32.dll", fns[5:])]
        return ctx

    def test_small_clean_program_not_packed(self):
        """A minimal clean C program with 8 imports should NOT be flagged."""
        ctx = self._make_clean_ctx(total_imports=8)
        detector = IATDetector()
        result = detector.detect(ctx)
        # Clean binary guard should suppress the small-IAT penalty
        assert not result.is_packed, (
            f"False positive: clean binary flagged as packed "
            f"(confidence={result.confidence}, reasons={result.reasons})"
        )

    def test_zero_imports_still_flagged(self):
        """Zero imports should always be suspicious even for standard sections."""
        ctx = self._make_clean_ctx(total_imports=0)
        ctx.pe._imports = []
        detector = IATDetector()
        result = detector.detect(ctx)
        # Zero IAT is suspicious even on clean-looking binaries
        assert result.is_packed

    def test_tiny_iat_with_high_entropy_flagged(self):
        """Small IAT + high entropy = packed (guard should not suppress)."""
        ctx = self._make_clean_ctx(total_imports=5)
        from packerscope.core.enums import EntropyClass
        from packerscope.core.models import EntropyResult, SectionEntropy

        ctx.entropy = EntropyResult(
            whole_file_entropy=7.8,
            whole_file_class=EntropyClass.VERY_HIGH,
            section_entropies=[
                SectionEntropy(
                    name=".text",
                    entropy=7.8,
                    entropy_class=EntropyClass.VERY_HIGH,
                    offset=0x400,
                    size=4096,
                ),
            ],
            max_section_entropy=7.8,
            min_section_entropy=7.8,
            mean_section_entropy=7.8,
        )
        detector = IATDetector()
        result = detector.detect(ctx)
        assert result.is_packed


# ── Heuristic Detector Guard Tests ────────────────────────────────────────


class TestHeuristicGuards:
    """Test that debug-info and timestamp checks require correlated signals."""

    def _make_minimal_ctx(self):
        """Minimal context with no strong packer signals."""
        ctx = make_ctx()
        from packerscope.core.enums import EntropyClass
        from packerscope.core.models import EntropyResult, ImportAnalysis, SectionEntropy

        ctx.sections = []
        ctx.entropy = EntropyResult(
            whole_file_entropy=3.0,
            whole_file_class=EntropyClass.LOW,
            section_entropies=[],
            max_section_entropy=3.0,
            min_section_entropy=3.0,
            mean_section_entropy=3.0,
        )
        ctx.imports = ImportAnalysis(
            total_imports=80,
            dll_count=5,
            api_count=80,
            dlls=["kernel32.dll"],
            suspicious_apis=[],
            has_dynamic_loading=False,
            anomaly_score=0.0,
            imports=[],
        )
        return ctx

    def test_missing_debug_info_alone_not_scored(self):
        """Missing debug info should not add to score when score is still low."""
        ctx = self._make_minimal_ctx()
        from unittest.mock import MagicMock

        struct = MagicMock()
        struct.has_debug_info = False
        struct.has_relocations = True
        struct.is_dll = False
        struct.has_overlay = False
        struct.compile_timestamp_valid = True
        struct.section_alignment = 0x1000
        struct.file_alignment = 0x200
        ctx.structure = struct

        detector = HeuristicDetector()
        result = detector.detect(ctx)
        # No strong signals → should remain CLEAN despite missing debug info
        assert not result.is_packed
        assert "No debug information present" not in result.reasons

    def test_timestamp_zero_with_large_imports_not_scored(self):
        """Timestamp=0 with many imports (>15) should NOT trigger penalty."""
        ctx = self._make_minimal_ctx()
        from unittest.mock import MagicMock

        struct = MagicMock()
        struct.has_debug_info = True
        struct.has_relocations = True
        struct.is_dll = False
        struct.has_overlay = False
        struct.compile_timestamp_valid = False  # timestamp anomaly
        struct.compile_timestamp = "1970-01-01"
        struct.section_alignment = 0x1000
        struct.file_alignment = 0x200
        ctx.structure = struct
        # 80 imports → guard should block the timestamp penalty

        detector = HeuristicDetector()
        result = detector.detect(ctx)
        assert not result.is_packed
        assert all("timestamp" not in r.lower() for r in result.reasons)

    def test_gui_app_diluted_whole_file_entropy_detected_as_packed(self):
        """Packed GUI app with uncompressed .rsrc (whole-file entropy ~5.8) must still be detected as packed."""
        ctx = make_ctx()
        ctx.entropy = EntropyResult(
            whole_file_entropy=5.80,
            whole_file_class=EntropyClass.MEDIUM,
            section_entropies=[
                SectionEntropy(
                    name="UPX0",
                    entropy=0.0,
                    entropy_class=EntropyClass.LOW,
                    offset=0x400,
                    size=0,
                ),
                SectionEntropy(
                    name="UPX1",
                    entropy=7.46,
                    entropy_class=EntropyClass.VERY_HIGH,
                    offset=0x400,
                    size=40960,
                ),
                SectionEntropy(
                    name=".rsrc",
                    entropy=3.50,
                    entropy_class=EntropyClass.LOW,
                    offset=0xA400,
                    size=20480,
                ),
            ],
            max_section_entropy=7.46,
            min_section_entropy=0.0,
            mean_section_entropy=3.65,
        )
        ctx.sections = [
            SectionInfo(
                name="UPX0",
                virtual_address=0x1000,
                virtual_size=0x10000,
                raw_size=0,
                raw_offset=0x400,
                entropy=0.0,
                entropy_class=EntropyClass.LOW,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=[],
                size_ratio=0.0,
            ),
            SectionInfo(
                name="UPX1",
                virtual_address=0x11000,
                virtual_size=0xA000,
                raw_size=0xA000,
                raw_offset=0x400,
                entropy=7.46,
                entropy_class=EntropyClass.VERY_HIGH,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                is_rwx=True,
                flags=[],
                size_ratio=1.0,
            ),
            SectionInfo(
                name=".rsrc",
                virtual_address=0x1B000,
                virtual_size=0x5000,
                raw_size=0x5000,
                raw_offset=0xA400,
                entropy=3.50,
                entropy_class=EntropyClass.LOW,
                is_executable=False,
                is_writable=False,
                is_readable=True,
                is_rwx=False,
                flags=[],
                size_ratio=1.0,
            ),
        ]
        ctx.detection_results = {
            "sections": DetectionResult(
                detector_name="sections",
                method=DetectionMethod.SECTION_ANALYSIS,
                is_packed=True,
                packer_hint=PackerType.UPX,
                confidence=0.85,
                reasons=["Packer section name(s) [UPX]: UPX0, UPX1"],
                details={"packer_scores": {"upx": 20}},
            ),
        }
        from packerscope.core.models import EntryPointAnalysis

        ctx.entrypoint = EntryPointAnalysis(
            entry_point_rva=0x11100,
            entry_point_section="UPX1",
            is_in_code_section=False,
            first_bytes_hex="5541574156",
            stub_detected=True,
            stub_type="UPX x64 entry stub",
            jump_chain_detected=False,
            nop_sled_detected=False,
            disassembly=[],
        )

        detector = HeuristicDetector()
        result = detector.detect(ctx)
        assert result.is_packed is True
        assert result.packer_hint == PackerType.UPX
        assert result.confidence >= 0.40

    def test_disasm_does_not_flag_generic_three_pushes_as_mew(self):
        """Generic 3-push function prologue must not trigger false MEW stub pattern."""
        from packerscope.utils.disasm import Disassembler

        disasm = Disassembler(is_64bit=False)
        if not disasm.is_available():
            pytest.skip("Capstone not available")

        # Standard function prologue: push ebp; push esi; push edi
        code = bytes.fromhex("55 56 57 8B EC") + b"\x90" * 20
        stub = disasm.detect_stub_pattern(code, address=0x1000)
        assert stub != "mew"

    def test_entrypoint_detector_flags_upx_x64_stub(self, tmp_path):
        """UPX x64 entry point prologue should be flagged and hint PackerType.UPX."""
        from packerscope.detectors.entrypoint_detector import EntryPointDetector
        from tests.helpers.pe_builder import build_minimal_pe

        upx_x64_ep = bytes.fromhex("55 41 57 41 56 41 55 41 54") + b"\x90" * 200
        pe_bytes = build_minimal_pe(ep_bytes=upx_x64_ep, is_64bit=True)
        pe_file = tmp_path / "upx_x64_ep.exe"
        pe_file.write_bytes(pe_bytes)

        with PEContext(pe_file) as ctx:
            assert ctx.initialize() is True
            det = EntryPointDetector()
            res = det.detect(ctx)
            assert res.is_packed is True
            assert res.packer_hint == PackerType.UPX
            assert "UPX x64" in res.details["stub_type"]
