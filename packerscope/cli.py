"""PackerScope command-line interface.

Provides the ``packerscope`` CLI for single file analysis and batch
scanning.

Usage:
    packerscope scan sample.exe
    packerscope scan --format json,html samples/
    packerscope batch samples/ --workers 8
    packerscope info sample.exe
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.console import Console
from rich.text import Text

from packerscope import __version__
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
from packerscope.utils.logger import setup_logging

if TYPE_CHECKING:
    from packerscope.core.models import AnalysisReport

console = Console()


def _configure_logging(
    config: Config,
    verbose: bool,
    debug: bool,
    json_log: bool,
    log_file: str | None,
) -> None:
    """Configure logging with precedence: CLI flags > env > config."""
    env_level = os.environ.get("PACKERSCOPE_LOG_LEVEL")
    cfg_level = (
        config.log_level.value if hasattr(config.log_level, "value") else str(config.log_level)
    )
    if debug:
        level = "DEBUG"
    elif verbose:
        level = "INFO"
    elif env_level:
        level = env_level
    else:
        level = cfg_level

    log_path = Path(log_file) if log_file else config.log_file
    json_output = json_log or config.log_json
    setup_logging(level=level, log_file=log_path, json_output=json_output)


def _resolve_config(ctx: click.Context, config_path: str | None) -> Config:
    """Load or update configuration when a subcommand --config is provided."""
    ctx.ensure_object(dict)
    if config_path is not None:
        config = Config.from_yaml(Path(config_path))
        ctx.obj["config"] = config
        ctx.obj["config_from_yaml"] = True
        verbose, debug, json_log, log_file = ctx.obj.get(
            "cli_log_args", (False, False, False, None)
        )
        _configure_logging(config, verbose, debug, json_log, log_file)
    return ctx.obj["config"]


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="PackerScope")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.option("--debug", is_flag=True, help="Enable debug logging")
@click.option("--json-log", is_flag=True, help="Output logs in JSON format")
@click.option("--log-file", type=click.Path(), default=None, help="Log to file")
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML configuration file",
)
@click.pass_context
def main(
    ctx: click.Context,
    verbose: bool,
    debug: bool,
    json_log: bool,
    log_file: str | None,
    config_path: str | None,
) -> None:
    """PackerScope — Automatic packer detection, classification & unpacking."""
    ctx.ensure_object(dict)
    ctx.obj["cli_log_args"] = (verbose, debug, json_log, log_file)
    ctx.obj["config_from_yaml"] = bool(config_path)

    config = Config.from_yaml(Path(config_path)) if config_path else Config()
    ctx.obj["config"] = config
    _configure_logging(config, verbose, debug, json_log, log_file)

    # Launch interactive shell when called with no subcommand
    if ctx.invoked_subcommand is None:
        from packerscope.shell import InteractiveShell

        InteractiveShell(config=ctx.obj["config"]).run()


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML configuration file",
)
@click.option(
    "--format",
    "-f",
    "formats",
    default=None,
    help="Report formats (comma-separated: json,csv,md,html)",
)
@click.option("--output", "-o", type=click.Path(), default=None, help="Output directory")
@click.option(
    "--unpack/--no-unpack",
    "unpack",
    default=None,
    help="Try unpacking when a packer is detected (default: config/env).",
)
@click.option("--no-verify", is_flag=True, help="Skip unpacking verification")
@click.pass_context
def scan(
    ctx: click.Context,
    target: str,
    config_path: str | None,
    formats: str | None,
    output: str | None,
    unpack: bool | None,
    no_verify: bool,
) -> None:
    """Analyze a PE file or directory for packer detection."""
    config = _resolve_config(ctx, config_path)

    if output:
        config.output_dir = Path(output)
    if unpack is not None:
        config.enable_unpack = unpack
    if no_verify:
        config.enable_verification = False
    if formats is not None:
        config.report_formats = parse_report_formats(formats)

    target_path = Path(target)
    orch = Orchestrator(config)

    if target_path.is_file():
        _analyze_single(orch, target_path)
    elif target_path.is_dir():
        _analyze_directory(orch, target_path, config)
    else:
        console.print(Text(f"Error: {target} is not a valid file or directory", style="red"))
        sys.exit(1)


@main.command()
@click.argument("directory", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML configuration file",
)
@click.option("--workers", "-w", type=int, default=None, help="Number of concurrent workers")
@click.option("--format", "-f", "formats", default=None, help="Report formats")
@click.option("--output", "-o", type=click.Path(), default=None, help="Output directory")
@click.option(
    "--unpack/--no-unpack",
    "unpack",
    default=None,
    help="Try unpacking when a packer is detected (default: config/env).",
)
@click.option("--no-verify", is_flag=True, help="Skip unpacking verification")
@click.pass_context
def batch(
    ctx: click.Context,
    directory: str,
    config_path: str | None,
    workers: int | None,
    formats: str | None,
    output: str | None,
    unpack: bool | None,
    no_verify: bool,
) -> None:
    """Batch-analyze all PE files in a directory."""
    config = _resolve_config(ctx, config_path)
    if output:
        config.output_dir = Path(output)
    if unpack is not None:
        config.enable_unpack = unpack
    if no_verify:
        config.enable_verification = False
    if workers is not None:
        config.max_workers = workers
    if formats is not None:
        config.report_formats = parse_report_formats(formats)
    elif not ctx.obj.get("config_from_yaml"):
        config.report_formats = parse_report_formats("json,csv")

    dir_path = Path(directory)
    pe_files = _find_pe_files(dir_path)

    if not pe_files:
        console.print(Text(f"No PE files found in {directory}", style="yellow"))
        return

    console.print(Text(f"Found {len(pe_files)} PE file(s) to analyze", style="cyan"))
    orch = Orchestrator(config)
    orch.initialize()

    reports = orch.analyze_batch(pe_files, max_workers=workers)
    print_batch_table(console, reports, total_files=len(pe_files))


@main.command()
@click.argument("file", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML configuration file",
)
@click.pass_context
def info(ctx: click.Context, file: str, config_path: str | None) -> None:
    """Show quick PE file information (no detection pipeline)."""
    config = _resolve_config(ctx, config_path)
    try:
        print_file_info(console, Path(file), config.max_file_size)
    except FileTooLargeError as e:
        console.print(Text(f"Error: {e}", style="red"))
        sys.exit(1)


@main.command()
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to YAML configuration file",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default=None,
    help="Output directory for unpacked binary and reports",
)
@click.option("--no-verify", is_flag=True, help="Skip unpacking verification")
@click.pass_context
def unpack(
    ctx: click.Context,
    target: str,
    config_path: str | None,
    output: str | None,
    no_verify: bool,
) -> None:
    """Unpack a packed PE file (forces unpacking pipeline)."""
    config = _resolve_config(ctx, config_path)
    config.enable_unpack = True
    if output:
        config.output_dir = Path(output)
    if no_verify:
        config.enable_verification = False

    target_path = Path(target)
    orch = Orchestrator(config)
    try:
        report = orch.analyze(target_path)
        _print_report(report)
        if not report.unpack_result or not report.unpack_result.success:
            sys.exit(1)
    except Exception as e:
        console.print(Text(f"Unpacking failed: {e}", style="red"))
        sys.exit(1)


def _analyze_single(orch: Orchestrator, file_path: Path) -> None:
    """Analyze a single file and print results."""
    try:
        report = orch.analyze(file_path)
        _print_report(report)
    except Exception as e:
        console.print(Text(f"Analysis failed: {e}", style="red"))
        sys.exit(1)


def _analyze_directory(orch: Orchestrator, dir_path: Path, config: Config) -> None:
    """Analyze all PE files in a directory using the concurrent batch pipeline."""
    pe_files = _find_pe_files(dir_path)
    if not pe_files:
        console.print(Text(f"No PE files found in {dir_path}", style="yellow"))
        return

    console.print(Text(f"Found {len(pe_files)} PE file(s)", style="cyan"))
    orch.initialize()
    reports = orch.analyze_batch(pe_files)

    for report in reports:
        _print_report_summary(report)

    if len(reports) < len(pe_files):
        skipped = len(pe_files) - len(reports)
        console.print(
            f"  [yellow]({skipped} file(s) skipped due to errors or size limits)[/yellow]"
        )


def _find_pe_files(directory: Path) -> list[Path]:
    """Recursively find PE files in a directory."""
    extensions = {".exe", ".dll", ".sys", ".drv", ".ocx", ".scr"}
    files = []
    for ext in extensions:
        files.extend(directory.rglob(f"*{ext}"))
    return sorted(files)


def _print_report(report: AnalysisReport) -> None:
    """Print a detailed Rich-formatted analysis report."""
    print_single_report(console, report, detailed_labels=False)


def _print_report_summary(report: AnalysisReport) -> None:
    """Print a one-line summary for batch processing."""
    print_report_summary(console, report)


if __name__ == "__main__":
    main()
