"""Unit tests for InteractiveShell."""

from __future__ import annotations

from unittest.mock import patch

from packerscope.config import Config
from packerscope.shell import InteractiveShell, _SessionStats


class TestInteractiveShell:
    """Tests for InteractiveShell instantiation and non-interactive methods."""

    def test_shell_initialization(self) -> None:
        config = Config()
        shell = InteractiveShell(config=config)
        assert shell._config is config
        assert isinstance(shell._stats, _SessionStats)
        assert shell._stats.files_scanned == 0

    def test_show_banner_runs_without_error(self) -> None:
        shell = InteractiveShell()
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_banner()
            assert mock_print.called

    def test_show_history_empty(self) -> None:
        shell = InteractiveShell()
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_history()
            assert mock_print.called

    def test_show_history_with_records(self) -> None:
        shell = InteractiveShell()
        shell._stats.files_scanned = 5
        shell._stats.files_packed = 2
        shell._stats.packers_found = ["UPX", "Themida"]
        with patch("packerscope.shell.console.print") as mock_print:
            shell._show_history()
            assert mock_print.called

    def test_show_settings_runs_without_error(self) -> None:
        shell = InteractiveShell()
        with patch("packerscope.shell.Prompt.ask", return_value="b"):
            with patch("packerscope.shell.console.print") as mock_print:
                shell._show_settings()
                assert mock_print.called
