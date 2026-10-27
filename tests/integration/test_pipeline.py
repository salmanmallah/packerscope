"""Integration tests for PackerScope orchestrator and CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from packerscope.cli import main
from packerscope.config import Config
from packerscope.orchestrator import Orchestrator
from tests.helpers.pe_builder import build_minimal_pe


@pytest.fixture
def mock_pe_file(tmp_path: Path) -> Path:
    """Create a structurally valid minimal PE file on disk."""
    sample_dir = tmp_path / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True)
    test_file = sample_dir / "dummy.exe"
    test_file.write_bytes(build_minimal_pe())
    return test_file


class TestCLI:
    """Integration tests for the CLI."""

    def test_info_command(self, mock_pe_file: Path):
        runner = CliRunner()
        result = runner.invoke(main, ["info", str(mock_pe_file)])
        assert result.exit_code == 0
        assert "dummy.exe" in result.output
        assert "MD5" in result.output
        assert "Size" in result.output

    def test_scan_command(self, mock_pe_file: Path, tmp_path: Path):
        runner = CliRunner()
        out_dir = tmp_path / "reports"
        out_dir.mkdir()
        result = runner.invoke(main, ["scan", str(mock_pe_file), "--output", str(out_dir)])
        assert result.exit_code == 0
        assert "NOT PACKED" in result.output

    def test_batch_command(self, mock_pe_file: Path, tmp_path: Path):
        runner = CliRunner()
        batch_out = tmp_path / "batch_out"
        result = runner.invoke(
            main,
            ["batch", str(mock_pe_file.parent), "--output", str(batch_out)],
        )
        assert result.exit_code == 0
        assert "Batch Analysis Results" in result.output
        assert "dummy.exe" in result.output


class TestOrchestrator:
    """Integration tests for the Orchestrator."""

    def test_pipeline_execution(self, mock_pe_file: Path, tmp_path: Path):
        config = Config(output_dir=tmp_path, report_formats=[])
        orch = Orchestrator(config)
        orch.initialize()

        report = orch.analyze(mock_pe_file)
        assert report.file_name == "dummy.exe"
        assert not report.verdict.is_packed
        assert report.analysis_duration_seconds >= 0.0
