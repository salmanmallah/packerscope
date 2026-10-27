"""PackerScope Interactive Shell.

Provides a beginner-friendly, menu-driven TUI that launches when
`packerscope.exe` is invoked without any arguments.  Power users can
still pass flags directly on the command line as before.

Usage (interactive):
    packerscope

Usage (direct / scripted):
    packerscope scan sample.exe
    packerscope batch samples/ --workers 8
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from packerscope import __author__, __email__, __version__
from packerscope.config import Config
from packerscope.exceptions import FileTooLargeError
from packerscope.orchestrator import Orchestrator
from packerscope.reporting.display import (
    parse_report_formats,
    print_batch_table,
    print_file_info,
    print_report_summary,
    print_single_report,
)

__all__ = ["InteractiveShell"]

console = Console()

_LOGO = r"""
  ____            _             ____
 |  _ \ __ _  ___| | _____ _ __/ ___|  ___ ___  _ __   ___
 | |_) / _ |/ __| |/ / _ \ '__\___ \ / __/ _ \| '_ \ / _ \
 |  __/ (_| | (__|   <  __/ |   ___) | (_| (_) | |_) |  __/
 |_|   \__,_|\___|_|\_\___|_|  |____/ \___\___/| .__/ \___|
                                                |_|
"""

_FORMAT_OPTIONS = {
    "1": "json",
    "2": "csv",
    "3": "md",
    "4": "html",
}


@dataclass
class _SessionStats:
    files_scanned: int = 0
    files_packed: int = 0
    files_skipped: int = 0
    packers_found: list = field(default_factory=list)


class InteractiveShell:
    def __init__(self, config=None):
        self._config = config or Config()
        self._stats = _SessionStats()

    def run(self):
        self._show_banner()
        while True:
            choice = self._show_menu()
            if choice == "1":
                self._wizard_scan()
            elif choice == "2":
                self._wizard_batch()
            elif choice == "3":
                self._wizard_info()
            elif choice == "4":
                self._show_settings()
            elif choice == "5":
                self._show_history()
            elif choice.lower() == "q":
                self._goodbye()
                break

    def _show_banner(self):
        console.print()
        console.print(Align.center(Text(_LOGO, style="bold cyan")))
        t = Table.grid(padding=(0, 2))
        t.add_column(justify="right", style="dim")
        t.add_column(style="bold white")
        t.add_row("Version", f"v{__version__}")
        t.add_row("Author", __author__)
        t.add_row("Contact", __email__)
        t.add_row("Purpose", "PE packer detection, classification & unpacking")
        console.print(Align.center(t))
        console.print()
        console.print(Rule("[dim]PackerScope Interactive Shell[/dim]"))
        console.print()

    def _show_menu(self):
        menu = Table.grid(padding=(0, 3))
        menu.add_column(style="bold yellow", justify="right", min_width=4)
        menu.add_column(style="white")
        menu.add_row("[1]", "Scan a file or directory")
        menu.add_row("[2]", "Batch scan  (multi-threaded)")
        menu.add_row("[3]", "File info   (quick PE details, no detection)")
        menu.add_row("[4]", "Settings")
        menu.add_row("[5]", "Session history")
        menu.add_row("[Q]", "Quit")
        console.print(
            Panel(
                menu,
                title="[bold cyan]PackerScope[/bold cyan]",
                subtitle=f"[dim]v{__version__}[/dim]",
                border_style="cyan",
                padding=(1, 3),
            )
        )
        valid = {"1", "2", "3", "4", "5", "q", "Q"}
        while True:
            choice = Prompt.ask(
                "\n[bold cyan]Choose an option[/bold cyan]", console=console
            ).strip()
            if choice in valid:
                console.print()
                return choice
            console.print(Text(f"  Invalid '{choice}'. Enter 1-5 or Q.", style="red"))

    def _wizard_scan(self):
        console.print(Rule("[bold cyan]Scan Wizard[/bold cyan]"))
        target_str = (
            Prompt.ask("[cyan]File or directory path[/cyan]", console=console).strip().strip('"')
        )
        target = Path(target_str)
        if not target.exists():
            console.print(Text(f"  Path not found: {target}\n", style="red"))
            return
        do_unpack = Confirm.ask(
            "[cyan]Attempt unpacking if packed?[/cyan]", default=False, console=console
        )
        output_dir = self._ask_output_dir()
        fmt_list = self._ask_formats()
        cfg = self._config.model_copy(deep=True)
        cfg.enable_unpack = do_unpack
        if output_dir:
            cfg.output_dir = output_dir
        if fmt_list:
            cfg.report_formats = parse_report_formats(fmt_list)
        orch = Orchestrator(cfg)
        console.print()
        if target.is_file():
            self._run_single(orch, target)
        else:
            self._run_directory(orch, target)
        self._ask_continue()

    def _wizard_batch(self):
        console.print(Rule("[bold cyan]Batch Scan Wizard[/bold cyan]"))
        dir_str = Prompt.ask("[cyan]Directory path[/cyan]", console=console).strip().strip('"')
        directory = Path(dir_str)
        if not directory.is_dir():
            console.print(Text(f"  Not a valid directory: {directory}\n", style="red"))
            return
        workers = IntPrompt.ask(
            "[cyan]Number of worker threads (1-16)[/cyan]",
            default=min(self._config.max_workers, 16),
            console=console,
        )
        if workers > 16:
            console.print(f"  [yellow]Clamping {workers} workers to safe maximum of 16[/yellow]")
            workers = 16
        workers = max(1, workers)
        do_unpack = Confirm.ask(
            "[cyan]Attempt unpacking if packed?[/cyan]", default=False, console=console
        )
        output_dir = self._ask_output_dir()
        fmt_list = self._ask_formats()
        cfg = self._config.model_copy(deep=True)
        cfg.enable_unpack = do_unpack
        cfg.max_workers = workers
        if output_dir:
            cfg.output_dir = output_dir
        if fmt_list:
            cfg.report_formats = parse_report_formats(fmt_list)
        from packerscope.utils.logger import setup_logging

        setup_logging(level="WARNING")
        extensions = {".exe", ".dll", ".sys", ".drv", ".ocx", ".scr"}
        pe_files = sorted(f for ext in extensions for f in directory.rglob(f"*{ext}"))
        if not pe_files:
            console.print(Text(f"  No PE files found in {directory}\n", style="yellow"))
            return
        console.print(f"\n  [cyan]Found {len(pe_files)} PE file(s) to analyze[/cyan]\n")
        orch = Orchestrator(cfg)
        orch.initialize()
        reports = orch.analyze_batch(pe_files, max_workers=workers)
        self._print_batch_table(reports, total=len(pe_files))
        self._update_stats(reports, skipped=len(pe_files) - len(reports))
        self._ask_continue()

    def _wizard_info(self):
        console.print(Rule("[bold cyan]File Info[/bold cyan]"))
        file_str = Prompt.ask("[cyan]PE file path[/cyan]", console=console).strip().strip('"')
        file_path = Path(file_str)
        if not file_path.is_file():
            console.print(Text(f"  File not found: {file_path}\n", style="red"))
            return

        try:
            print_file_info(console, file_path, self._config.max_file_size)
        except FileTooLargeError as exc:
            console.print(Text(f"  Error: {exc}", style="red"))

        console.print()
        self._ask_continue()

    def _show_settings(self):
        console.print(Rule("[bold cyan]Settings[/bold cyan]"))
        while True:
            cfg_table = Table(title="Current Configuration", show_lines=True)
            cfg_table.add_column("#", style="yellow", justify="right")
            cfg_table.add_column("Setting", style="cyan")
            cfg_table.add_column("Value", style="white")
            cfg_table.add_row(
                "1", "Max file size", f"{self._config.max_file_size / 1024 / 1024:.0f} MB"
            )
            cfg_table.add_row("2", "Max workers", str(self._config.max_workers))
            cfg_table.add_row("3", "Output directory", Text(str(self._config.output_dir)))
            cfg_table.add_row(
                "4", "Enable unpacking", "Yes" if self._config.enable_unpack else "No"
            )
            cfg_table.add_row("B", "Back to main menu", "")
            console.print(cfg_table)
            choice = (
                Prompt.ask("[cyan]Select setting to change[/cyan]", console=console).strip().lower()
            )
            if choice == "b":
                break
            elif choice == "1":
                mb = IntPrompt.ask(
                    "[cyan]Max file size (MB)[/cyan]",
                    default=int(self._config.max_file_size / 1024 / 1024),
                    console=console,
                )
                self._config.max_file_size = mb * 1024 * 1024
                console.print(f"  [green]Set to {mb} MB[/green]\n")
            elif choice == "2":
                w = IntPrompt.ask(
                    "[cyan]Max workers[/cyan]", default=self._config.max_workers, console=console
                )
                self._config.max_workers = max(1, w)
                console.print(f"  [green]Set to {w} workers[/green]\n")
            elif choice == "3":
                d = Prompt.ask(
                    "[cyan]Output directory[/cyan]",
                    default=str(self._config.output_dir),
                    console=console,
                )
                self._config.output_dir = Path(d)
                console.print(Text(f"  Set to {d}\n", style="green"))
            elif choice == "4":
                self._config.enable_unpack = not self._config.enable_unpack
                state = "enabled" if self._config.enable_unpack else "disabled"
                console.print(f"  [green]Unpacking {state}[/green]\n")
            else:
                console.print(Text(f"  Invalid '{choice}'\n", style="red"))

    def _show_history(self):
        console.print(Rule("[bold cyan]Session History[/bold cyan]"))
        t = Table(title="This Session", show_lines=True)
        t.add_column("Metric", style="cyan")
        t.add_column("Count", justify="right", style="bold white")
        t.add_row("Files scanned", str(self._stats.files_scanned))
        pk = (
            f"[red]{self._stats.files_packed}[/red]"
            if self._stats.files_packed
            else "[green]0[/green]"
        )
        t.add_row("Files packed", pk)
        t.add_row("Files skipped", str(self._stats.files_skipped))
        if self._stats.packers_found:
            t.add_row("Packers identified", ", ".join(sorted(set(self._stats.packers_found))))
        else:
            t.add_row("Packers identified", "[dim]none[/dim]")
        console.print(t)
        console.print()

    def _run_single(self, orch, file_path):
        from packerscope.utils.logger import setup_logging

        setup_logging(level="WARNING")
        try:
            with console.status(Text(f"Analyzing {file_path.name}...", style="cyan")):
                report = orch.analyze(file_path)
            self._print_single_report(report)
            self._update_stats([report])
        except Exception as exc:
            msg = Text("  ")
            msg.append("SKIPPED", style="yellow")
            msg.append(f" - {exc}\n")
            console.print(msg)
            self._stats.files_skipped += 1

    def _run_directory(self, orch, dir_path):
        from packerscope.utils.logger import setup_logging

        setup_logging(level="WARNING")
        extensions = {".exe", ".dll", ".sys", ".drv", ".ocx", ".scr"}
        pe_files = sorted(f for ext in extensions for f in dir_path.rglob(f"*{ext}"))
        if not pe_files:
            console.print(Text(f"  No PE files found in {dir_path}\n", style="yellow"))
            return
        console.print(f"  [cyan]Found {len(pe_files)} PE file(s)[/cyan]\n")
        orch.initialize()
        reports = orch.analyze_batch(pe_files)
        for report in reports:
            self._print_summary_line(report)
        if len(reports) < len(pe_files):
            skipped = len(pe_files) - len(reports)
            console.print(f"\n  [yellow]({skipped} file(s) skipped)[/yellow]")
            self._stats.files_skipped += skipped
        self._update_stats(reports)
        console.print()

    def _print_single_report(self, report):
        print_single_report(console, report, detailed_labels=True)

    def _print_summary_line(self, report):
        print_report_summary(console, report)

    def _print_batch_table(self, reports, total):
        print_batch_table(console, reports, total_files=total)

    def _update_stats(self, reports, skipped=0):
        self._stats.files_scanned += len(reports)
        self._stats.files_skipped += skipped
        for r in reports:
            if r.verdict.is_packed:
                self._stats.files_packed += 1
                packer = r.verdict.packer.value
                if packer not in ("unknown", "none", "invalid"):
                    self._stats.packers_found.append(packer)

    def _ask_output_dir(self):
        use_custom = Confirm.ask(
            "[cyan]Save reports to custom directory?[/cyan]", default=False, console=console
        )
        if use_custom:
            d = Prompt.ask("[cyan]Output directory[/cyan]", console=console).strip().strip('"')
            return Path(d)
        return None

    def _ask_formats(self):
        console.print("\n  [dim]Formats: [1] json  [2] csv  [3] md  [4] html[/dim]")
        raw = Prompt.ask(
            "[cyan]Formats (e.g. 1,2 — default: json)[/cyan]", default="1", console=console
        )
        result = []
        for part in raw.split(","):
            part = part.strip()
            if part in _FORMAT_OPTIONS:
                result.append(_FORMAT_OPTIONS[part])
            elif part in _FORMAT_OPTIONS.values():
                result.append(part)
        return result or ["json"]

    def _ask_continue(self):
        Prompt.ask("[dim]Press Enter to return to main menu[/dim]", default="", console=console)
        console.print()

    def _goodbye(self):
        console.print()
        console.print(
            Panel(
                Align.center(
                    Text.from_markup(
                        f"[bold cyan]Thanks for using PackerScope![/bold cyan]\n"
                        f"[dim]Scanned {self._stats.files_scanned} file(s). "
                        f"{self._stats.files_packed} packed detected.[/dim]"
                    )
                ),
                border_style="cyan",
            )
        )
        console.print()
