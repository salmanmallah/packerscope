"""Unit tests for the Orchestrator pipeline."""

from __future__ import annotations

import concurrent.futures
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from packerscope.cli import _configure_logging
from packerscope.config import Config
from packerscope.context import PEContext
from packerscope.core.enums import ConfidenceLevel, LogLevel, PackerType, ReportFormat
from packerscope.core.models import AnalysisReport, PackerVerdict, UnpackResult
from packerscope.exceptions import FileTooLargeError
from packerscope.orchestrator import Orchestrator
from tests.helpers.pe_builder import build_minimal_pe


class TestOrchestrator:
    """Test suite for Orchestrator initialization and analysis flow."""

    def test_orchestrator_initialization_idempotent(self, tmp_path: Path):
        """Verify initialize() can be called multiple times safely."""
        config = Config(output_dir=tmp_path, report_formats=[])
        orch = Orchestrator(config)
        assert not orch._initialized

        orch.initialize()
        assert orch._initialized

        # Calling again should be a no-op
        orch.initialize()
        assert orch._initialized

    def test_orchestrator_initialization_thread_safe(self, tmp_path: Path):
        """Verify initialize() is thread-safe under concurrent execution."""
        config = Config(output_dir=tmp_path, report_formats=[])
        orch = Orchestrator(config)

        def init_worker():
            orch.initialize()
            return orch._initialized

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(init_worker) for _ in range(16)]
            results = [f.result() for f in futures]

        assert all(results)
        assert orch._initialized

    def test_analyze_nonexistent_file(self, tmp_path: Path):
        """Verify analyze() raises FileNotFoundError for missing file."""
        orch = Orchestrator(Config(output_dir=tmp_path, report_formats=[]))
        missing_path = tmp_path / "does_not_exist.exe"

        with pytest.raises(FileNotFoundError):
            orch.analyze(missing_path)

    def test_analyze_oversized_file(self, tmp_path: Path):
        """Verify analyze() raises FileTooLargeError when file size exceeds limit."""
        config = Config(output_dir=tmp_path, max_file_size=50, report_formats=[])
        orch = Orchestrator(config)

        sample = tmp_path / "big_sample.exe"
        sample.write_bytes(b"A" * 100)

        with pytest.raises(FileTooLargeError) as exc_info:
            orch.analyze(sample)

        assert exc_info.value.file_size == 100
        assert exc_info.value.max_size == 50

    def test_analyze_invalid_pe_verdict_and_reports(self, tmp_path: Path):
        """H3: Truncated MZ file produces PackerType.INVALID verdict and writes all reports."""
        config = Config(
            output_dir=tmp_path,
            report_formats=[
                ReportFormat.JSON,
                ReportFormat.HTML,
                ReportFormat.MARKDOWN,
                ReportFormat.CSV,
            ],
        )
        orch = Orchestrator(config)

        corrupt = tmp_path / "truncated.exe"
        corrupt.write_bytes(b"MZ\x90\x00")

        report = orch.analyze(corrupt)
        assert isinstance(report, AnalysisReport)
        assert report.verdict.packer == PackerType.INVALID
        assert report.verdict.is_packed is False
        assert len(report.errors) > 0

        reports_dir = tmp_path / "reports"
        assert reports_dir.exists()
        generated = list(reports_dir.iterdir())
        assert len(generated) >= 4

    def test_analyze_with_unpacking_disabled(self, temp_pe_file: Path, tmp_path: Path):
        """Verify analyze() skips unpacking when enable_unpack is False."""
        config = Config(output_dir=tmp_path, enable_unpack=False, report_formats=[])
        orch = Orchestrator(config)

        report = orch.analyze(temp_pe_file)
        assert isinstance(report, AnalysisReport)
        assert report.unpack_result is None

    def test_unpacked_output_paths_disambiguated_by_sha256_prefix(self, tmp_path: Path):
        """M4a: Same-basename samples in different folders get distinct unpacked paths with sha256[:8]."""
        dir_a = tmp_path / "a"
        dir_b = tmp_path / "b"
        dir_a.mkdir()
        dir_b.mkdir()

        sample_a = dir_a / "sample.exe"
        sample_b = dir_b / "sample.exe"
        sample_a.write_bytes(build_minimal_pe(timestamp=0x65000001))
        sample_b.write_bytes(build_minimal_pe(timestamp=0x65000002))

        fake_upx = tmp_path / "upx.exe"
        fake_upx.write_bytes(b"MZ")

        config = Config(
            output_dir=tmp_path,
            upx_path=fake_upx,
            enable_unpack=True,
            enable_verification=False,
            report_formats=[],
        )
        orch = Orchestrator(config)
        orch.initialize()

        def fake_run(cmd, **_kwargs):
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(build_minimal_pe())
            proc = MagicMock()
            proc.returncode = 0
            proc.stdout = "Unpacked 1 file."
            proc.stderr = ""
            return proc

        with (
            patch("subprocess.run", side_effect=fake_run),
            PEContext(sample_a, config=config) as ctx_a,
            PEContext(sample_b, config=config) as ctx_b,
        ):
            assert ctx_a.initialize() is True
            assert ctx_b.initialize() is True
            ctx_a.verdict = PackerVerdict(
                is_packed=True,
                packer=PackerType.UPX,
                confidence=0.9,
                confidence_level=ConfidenceLevel.VERY_HIGH,
            )
            ctx_b.verdict = PackerVerdict(
                is_packed=True,
                packer=PackerType.UPX,
                confidence=0.9,
                confidence_level=ConfidenceLevel.VERY_HIGH,
            )
            orch._run_unpacking(ctx_a)
            orch._run_unpacking(ctx_b)

            assert ctx_a.unpack_result is not None and ctx_a.unpack_result.success
            assert ctx_b.unpack_result is not None and ctx_b.unpack_result.success
            path_a = Path(ctx_a.unpack_result.unpacked_path)
            path_b = Path(ctx_b.unpack_result.unpacked_path)
            assert path_a != path_b
            assert ctx_a.metadata is not None and ctx_b.metadata is not None
            assert ctx_a.metadata.sha256[:8] in path_a.name
            assert ctx_b.metadata.sha256[:8] in path_b.name
            assert path_a.exists() and path_b.exists()

    def test_enable_yara_false_skips_yara_detector(self, tmp_path: Path):
        """M9: Config(enable_yara=False) prevents registering the yara detector."""
        config = Config(output_dir=tmp_path, enable_yara=False, report_formats=[])
        orch = Orchestrator(config)
        orch.initialize()
        names = [d.name for d in orch._plugin_manager.get_detectors()]
        assert "yara" not in names

    @patch("packerscope.cli.setup_logging")
    def test_config_log_level_passed_to_setup_logging(
        self, mock_setup_logging: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """M9: Config(log_level=LogLevel.WARNING) passes 'warning' to setup_logging."""
        monkeypatch.delenv("PACKERSCOPE_LOG_LEVEL", raising=False)
        config = Config(output_dir=tmp_path, log_level=LogLevel.WARNING, report_formats=[])
        _configure_logging(config, verbose=False, debug=False, json_log=False, log_file=None)
        mock_setup_logging.assert_called_once()
        assert mock_setup_logging.call_args.kwargs["level"].upper() == "WARNING"

    def test_batch_analyze(self, tmp_path: Path):
        """Verify analyze_batch processes multiple files concurrently."""
        config = Config(output_dir=tmp_path, report_formats=[])
        orch = Orchestrator(config)

        file1 = tmp_path / "f1.exe"
        file2 = tmp_path / "f2.exe"
        content = build_minimal_pe()
        file1.write_bytes(content)
        file2.write_bytes(content)

        reports = orch.analyze_batch([file1, file2], max_workers=2)
        assert len(reports) == 2
        assert all(isinstance(r, AnalysisReport) for r in reports)

    def test_batch_analyze_with_oversized_file(self, tmp_path: Path):
        """Verify analyze_batch isolates oversized file error and completes valid files."""
        config = Config(output_dir=tmp_path, max_file_size=100, report_formats=[])
        orch = Orchestrator(config)

        valid_file = tmp_path / "valid.exe"
        valid_file.write_bytes(b"MZ" + b"\x00" * 50)

        oversized_file = tmp_path / "huge.exe"
        oversized_file.write_bytes(b"MZ" + b"\x00" * 500)

        reports = orch.analyze_batch([valid_file, oversized_file], max_workers=2)
        assert len(reports) == 1
        assert reports[0].file_name == "valid.exe"
