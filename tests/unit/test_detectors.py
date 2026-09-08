"""Unit tests for PackerScope detectors."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, PropertyMock

import pytest

from packerscope.core.enums import DetectionMethod, EntropyClass, PackerType
from packerscope.core.models import DetectionResult, EntropyResult, SectionEntropy, SectionInfo
from packerscope.detectors.entropy_detector import EntropyDetector
from packerscope.detectors.heuristic_detector import HeuristicDetector
from packerscope.detectors.iat_detector import IATDetector
from packerscope.detectors.section_detector import SectionDetector
from packerscope.signatures.peid_parser import PEiDParser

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
        ctx.sections = []
        ctx.imports = None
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
        assert result.confidence > 0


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
