"""Unit tests for top-level PackerScope convenience API."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

import packerscope
from packerscope.config import Config
from packerscope.core.enums import PackerType
from packerscope.core.models import AnalysisReport
from tests.helpers.pe_builder import build_minimal_pe

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def sample_pe_file(tmp_path: Path) -> Path:
    """Create a minimal valid PE file fixture."""
    test_file = tmp_path / "sample.exe"
    test_file.write_bytes(build_minimal_pe())
    return test_file


class TestTopLevelAPI:
    """Tests for packerscope.scan, detect, and batch_scan."""

    def test_scan_function(self, sample_pe_file: Path, tmp_path: Path) -> None:
        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        result = packerscope.scan(sample_pe_file, config=cfg)
        assert isinstance(result, AnalysisReport)
        assert result.file_name == "sample.exe"
        assert result.is_packed is False
        assert result.verdict.packer == PackerType.NONE
        assert isinstance(result.packer, str)
        assert isinstance(result.confidence, float)
        assert isinstance(result.reasons, list)

    def test_detect_alias(self, sample_pe_file: Path, tmp_path: Path) -> None:
        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        result = packerscope.detect(sample_pe_file, config=cfg)
        assert isinstance(result, AnalysisReport)
        assert result.file_name == "sample.exe"
        assert result.is_packed is False

    def test_batch_scan_function(self, sample_pe_file: Path, tmp_path: Path) -> None:
        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        results = packerscope.batch_scan(tmp_path, config=cfg)
        assert len(results) == 1
        assert results[0].file_name == "sample.exe"

    def test_batch_scan_ignores_non_pe_files(self, sample_pe_file: Path, tmp_path: Path) -> None:
        (tmp_path / "readme.txt").write_text("hello", encoding="utf-8")
        (tmp_path / "data.json").write_text("{}", encoding="utf-8")
        (tmp_path / "script.py").write_text("print(1)", encoding="utf-8")
        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        results = packerscope.batch_scan(tmp_path, config=cfg)
        assert len(results) == 1
        assert results[0].file_name == "sample.exe"
