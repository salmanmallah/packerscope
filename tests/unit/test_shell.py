"""Unit tests for InteractiveShell."""

from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

from packerscope.config import Config
from packerscope.shell import InteractiveShell, _SessionStats
from tests.helpers.pe_builder import build_minimal_pe

if TYPE_CHECKING:
    from pathlib import Path


class TestInteractiveShell:
    """Tests for InteractiveShell instantiation and non-interactive methods."""

    def test_shell_initialization(self, tmp_path: Path) -> None:
        config = Config(output_dir=tmp_path / "out", report_formats=[])
        shell = InteractiveShell(config=config)
        assert shell._config is config
        assert isinstance(shell._stats, _SessionStats)
        assert shell._stats.files_scanned == 0

    def test_show_banner_runs_without_error(self, tmp_path: Path) -> None:
        shell = InteractiveShell(config=Config(output_dir=tmp_path / "out", report_formats=[]))
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_banner()
            assert mock_print.called

    def test_show_history_empty(self, tmp_path: Path) -> None:
        shell = InteractiveShell(config=Config(output_dir=tmp_path / "out", report_formats=[]))
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_history()
            assert mock_print.called

    def test_show_history_with_records(self, tmp_path: Path) -> None:
        shell = InteractiveShell(config=Config(output_dir=tmp_path / "out", report_formats=[]))
        shell._stats.files_scanned = 5
        shell._stats.files_packed = 2
        shell._stats.packers_found = ["UPX", "Themida"]
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_history()
            assert mock_print.called

    def test_show_settings_runs_without_error(self, tmp_path: Path) -> None:
        shell = InteractiveShell(config=Config(output_dir=tmp_path / "out", report_formats=[]))
        with (
            patch("packerscope.shell.Prompt.ask", return_value="b"),
            patch("packerscope.shell.console.print") as mock_print,
        ):
            shell._show_settings()
            assert mock_print.called

    def test_wizard_info_handles_oversized_file(self, tmp_path: Path) -> None:
        pe_path = tmp_path / "sample.exe"
        pe_path.write_bytes(build_minimal_pe())
        cfg = Config(max_file_size=50, output_dir=tmp_path / "out", report_formats=[])
        shell = InteractiveShell(config=cfg)
        with (
            patch("packerscope.shell.Prompt.ask", side_effect=[str(pe_path), ""]),
            patch("packerscope.shell.console.print") as mock_print,
        ):
            shell._wizard_info()
            assert mock_print.called
