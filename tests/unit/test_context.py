"""Unit tests for PEContext shared blackboard."""

from __future__ import annotations

from pathlib import Path

import pytest

from packerscope.config import Config, DetectorConfig
from packerscope.context import PEContext
from packerscope.core.enums import ConfidenceLevel, DetectionMethod, EntropyClass, PackerType
from packerscope.core.models import AnalysisReport, DetectionResult, PackerVerdict, SectionInfo
from tests.helpers.pe_builder import build_minimal_pe


class TestPEContext:
    """Test suite for PEContext state management and reporting."""

    def test_context_missing_file_raises(self, tmp_path: Path):
        """Verify PEContext initialization raises FileNotFoundError if file is missing."""
        missing = tmp_path / "missing.exe"
        with pytest.raises(FileNotFoundError):
            PEContext(missing)

    def test_context_lifecycle_and_initialization(self, tmp_path: Path):
        """Verify context manager lifecycle and initialize() logic with a valid PE."""
        sample = tmp_path / "sample.exe"
        content = build_minimal_pe()
        sample.write_bytes(content)

        with PEContext(sample) as ctx:
            assert ctx.file_path == sample.resolve()
            assert ctx.initialize() is True
            assert ctx.is_valid_pe is True
            assert ctx.metadata is not None
            assert len(ctx.metadata.sha256) == 64
            assert ctx.raw_data == content

    def test_sections_populated_at_initialize_without_entropy_detector(self, tmp_path: Path):
        """M3: ctx.sections is populated during initialize() even when EntropyDetector is disabled."""
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())

        cfg = Config(output_dir=tmp_path, detectors=DetectorConfig(entropy=False))
        with PEContext(sample, config=cfg) as ctx:
            assert ctx.initialize() is True
            assert len(ctx.sections) >= 2
            first = ctx.sections[0]
            assert isinstance(first, SectionInfo)
            assert first.name == ".text"
            assert first.entropy > 0.0
            assert isinstance(first.entropy_class, EntropyClass)
            assert "MEM_EXECUTE" in first.flags
            assert first.size_ratio > 0.0

    def test_corrupt_pe_records_error_and_marks_invalid(self, tmp_path: Path):
        """Corrupt MZ buffer sets not ctx.pe.is_valid and appends 'Failed to parse PE'."""
        corrupt = tmp_path / "corrupt.exe"
        corrupt.write_bytes(b"MZ" + b"\x00" * 40)

        with PEContext(corrupt) as ctx:
            ok = ctx.initialize()
            assert ok is False
            assert ctx.pe is not None
            assert not ctx.pe.is_valid
            assert not ctx.is_valid_pe
            assert any("Failed to parse PE" in err for err in ctx.errors)

    def test_context_add_detection_and_build_report(self, tmp_path: Path):
        """Verify adding detections, errors, warnings, and building final report."""
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())

        with PEContext(sample) as ctx:
            ctx.initialize()
            det_result = DetectionResult(
                detector_name="test_detector",
                method=DetectionMethod.HEURISTIC,
                is_packed=True,
                confidence=0.85,
                packer_hint=PackerType.UPX,
                reasons=["Suspicious section names"],
            )
            ctx.add_detection("test_detector", det_result)
            ctx.add_error("Non-fatal test error")
            ctx.add_warning("Test warning")

            ctx.verdict = PackerVerdict(
                is_packed=True,
                packer=PackerType.UPX,
                confidence=0.85,
                confidence_level=ConfidenceLevel.HIGH,
                reasons=["Suspicious section names"],
            )

            report = ctx.build_report()
            assert isinstance(report, AnalysisReport)
            assert report.verdict.is_packed is True
            assert report.verdict.packer == PackerType.UPX
            assert "Non-fatal test error" in report.errors
            assert "Test warning" in report.warnings
