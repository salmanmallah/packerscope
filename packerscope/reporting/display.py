"""Shared Rich display and formatting utilities for CLI and interactive shell."""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from packerscope.core.enums import PackerType, ReportFormat
from packerscope.exceptions import FileTooLargeError

if TYPE_CHECKING:
    from rich.console import Console

    from packerscope.core.models import AnalysisReport, PackerVerdict

_UNSAFE_FILENAME_RE = re.compile(r'[<>:"|?*\x00-\x1f/\\]')

FORMAT_MAP: dict[str, ReportFormat] = {
    "json": ReportFormat.JSON,
    "csv": ReportFormat.CSV,
    "md": ReportFormat.MARKDOWN,
    "markdown": ReportFormat.MARKDOWN,
    "html": ReportFormat.HTML,
}


def sanitize_filename(name: str) -> str:
    """Sanitize a sample filename for safe use in output report filenames.

    Extracts the basename after replacing path separators and replaces any
    filesystem-hostile characters (``<``, ``>``, ``:``, ``"``, ``|``, ``?``,
    ``*``, and control characters ``0x00``–``0x1F``) with ``_``.

    Args:
        name: Raw filename or path string.

    Returns:
        Safe non-empty filename string (falls back to ``"sample"``).
    """
    cleaned = Path(str(name).replace("/", "_").replace("\\", "_")).name
    cleaned = _UNSAFE_FILENAME_RE.sub("_", cleaned).strip()
    if not cleaned or cleaned in {".", ".."} or not Path(cleaned).stem.strip("."):
        return "sample"
    return cleaned


def parse_report_formats(formats: str | list[str]) -> list[ReportFormat]:
    """Parse a comma-separated string or list of format names into enums.

    Args:
        formats: Format string (e.g. ``"json,html"``) or list of format names.

    Returns:
        List of resolved :class:`ReportFormat` values.
    """
    if isinstance(formats, str):
        items = [part.strip().lower() for part in formats.split(",")]
    else:
        items = [str(part).strip().lower() for part in formats]
    return [FORMAT_MAP[item] for item in items if item in FORMAT_MAP]


def validate_file_size(file_path: Path, max_file_size: int) -> None:
    """Ensure ``file_path`` does not exceed ``max_file_size`` bytes.

    Args:
        file_path: Path to the file to inspect.
        max_file_size: Maximum permitted size in bytes.

    Raises:
        FileTooLargeError: If the file size exceeds ``max_file_size``.
    """
    file_size = file_path.stat().st_size
    if file_size > max_file_size:
        raise FileTooLargeError(
            "File exceeds maximum allowed size",
            file_size=file_size,
            max_size=max_file_size,
        )


def format_packer_label(verdict: PackerVerdict) -> str:
    """Format a human-readable packer label for a verdict.

    Clean files always return ``"none"`` (never ``"unknown"``), while invalid
    PE files return ``"invalid"`` and packed files with an unidentified packer
    return ``"unknown (pe)"``.

    Args:
        verdict: The analysis verdict.

    Returns:
        Display label for the packer column.
    """
    if verdict.packer == PackerType.INVALID:
        return "invalid"
    if not verdict.is_packed:
        return "none"
    if verdict.packer == PackerType.UNKNOWN:
        return "unknown (pe)"
    return verdict.packer.value


def print_single_report(
    console: Console,
    report: AnalysisReport,
    detailed_labels: bool = False,
) -> None:
    """Print a detailed Rich-formatted analysis report to ``console``.

    Args:
        console: Rich console instance.
        report: Analysis report to render.
        detailed_labels: Whether to use the interactive shell's aligned labels.
    """
    v = report.verdict
    if v.packer == PackerType.INVALID:
        color = "yellow"
        status = "INVALID PE"
    elif v.is_packed:
        color = "red"
        status = "PACKED"
    else:
        color = "green"
        status = "NOT PACKED"

    console.print(
        Panel(
            Text(status, style=f"bold {color}"),
            title=Text(report.file_name, style="bold"),
            subtitle=f"Confidence: {v.confidence:.1%} ({v.confidence_level.value})",
            border_style=color,
        )
    )

    if v.is_packed:
        label = "  Packer : " if detailed_labels else "  Packer: "
        packer_line = Text(label)
        packer_line.append(v.packer.value, style="yellow bold")
        console.print(packer_line)

    if v.reasons:
        heading = (
            "\n  [bold]Detection Reasons:[/bold]"
            if detailed_labels
            else "\n  [bold]Reasons:[/bold]"
        )
        bullet = "-" if detailed_labels else "•"
        console.print(heading)
        for r in v.reasons[:8]:
            console.print(Text(f"    {bullet} {r}"))

    if detailed_labels:
        console.print(f"\n  MD5    : [dim]{report.metadata.md5}[/dim]")
        console.print(f"  SHA256 : [dim]{report.metadata.sha256}[/dim]")
        console.print(f"  Size   : {report.metadata.file_size:,} bytes")
        console.print(f"  Time   : {report.analysis_duration_seconds:.3f}s")
    else:
        console.print(f"\n  MD5:    [dim]{report.metadata.md5}[/dim]")
        console.print(f"  SHA256: [dim]{report.metadata.sha256}[/dim]")
        console.print(f"  Size:   {report.metadata.file_size:,} bytes")
        console.print(f"  Time:   {report.analysis_duration_seconds:.3f}s")
    console.print()


def print_report_summary(console: Console, report: AnalysisReport) -> None:
    """Print a one-line summary for directory/batch processing.

    Args:
        console: Rich console instance.
        report: Analysis report to summarize.
    """
    v = report.verdict
    line = Text(f"  {report.file_name:40s} ")
    if v.packer == PackerType.INVALID:
        line.append("INVALID PE", style="yellow")
    elif v.is_packed:
        line.append("PACKED", style="red")
        line.append(f" [{v.packer.value}]")
    else:
        line.append("CLEAN", style="green")
    line.append(f" ({v.confidence:.0%}) {report.analysis_duration_seconds:.2f}s")
    console.print(line)


def print_batch_table(
    console: Console,
    reports: list[AnalysisReport],
    total_files: int,
) -> None:
    """Print a Rich table summarizing batch analysis results.

    Args:
        console: Rich console instance.
        reports: Completed analysis reports.
        total_files: Total number of candidate PE files discovered.
    """
    table = Table(title="Batch Analysis Results", show_lines=True)
    table.add_column("File", style="cyan")
    table.add_column("Packed", justify="center")
    table.add_column("Packer", style="yellow")
    table.add_column("Confidence")
    table.add_column("Duration")

    for r in reports:
        if r.verdict.packer == PackerType.INVALID:
            packed_str = "[yellow]INVALID[/yellow]"
        elif r.verdict.is_packed:
            packed_str = "[red]YES[/red]"
        else:
            packed_str = "[green]NO[/green]"

        table.add_row(
            Text(r.file_name),
            packed_str,
            Text(format_packer_label(r.verdict)),
            f"{r.verdict.confidence:.1%}",
            f"{r.analysis_duration_seconds:.2f}s",
        )

    console.print(table)
    packed_count = sum(1 for r in reports if r.verdict.is_packed)
    summary_text = f"\n[bold]Summary:[/bold] {packed_count}/{len(reports)} files detected as packed"
    if len(reports) < total_files:
        skipped = total_files - len(reports)
        summary_text += (
            f" [yellow]({skipped} file(s) skipped due to errors or size limits)[/yellow]"
        )
    console.print(summary_text)
    console.print()


def print_file_info(
    console: Console,
    file_path: Path,
    max_file_size: int,
) -> None:
    """Validate file size and print quick PE metadata and section details.

    Args:
        console: Rich console instance.
        file_path: Path to the PE file.
        max_file_size: Maximum allowed file size in bytes.

    Raises:
        FileTooLargeError: If the file exceeds ``max_file_size``.
    """
    validate_file_size(file_path, max_file_size)

    from packerscope.context import PEContext

    with PEContext(file_path) as pctx:
        pctx.initialize()

        console.print(
            Panel(
                Text(file_path.name, style="bold cyan"),
                subtitle=Text(str(file_path)),
            )
        )

        if pctx.metadata:
            m = pctx.metadata
            table = Table(title="File Metadata")
            table.add_column("Property", style="cyan")
            table.add_column("Value")
            table.add_row("MD5", m.md5)
            table.add_row("SHA256", m.sha256)
            table.add_row("Imphash", m.imphash or "N/A")
            table.add_row(
                "Size",
                f"{m.file_size:,} bytes ({m.file_size / 1024 / 1024:.2f} MB)",
            )
            table.add_row("Machine", Text(str(m.machine_type)))
            console.print(table)

        if pctx.sections:
            sec_table = Table(title="Sections")
            sec_table.add_column("Name")
            sec_table.add_column("VSize", justify="right")
            sec_table.add_column("RSize", justify="right")
            sec_table.add_column("Entropy", justify="right")
            sec_table.add_column("Flags")

            for sec in pctx.sections:
                flags: list[str] = []
                if getattr(sec, "is_executable", False):
                    flags.append("X")
                if getattr(sec, "is_readable", False):
                    flags.append("R")
                if getattr(sec, "is_writable", False):
                    flags.append("W")
                sec_table.add_row(
                    Text(sec.name),
                    f"{sec.virtual_size:,}",
                    f"{sec.raw_size:,}",
                    f"{sec.entropy:.4f}",
                    "/".join(flags) or "-",
                )
            console.print(sec_table)
