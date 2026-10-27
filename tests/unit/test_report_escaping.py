"""Unit tests for report escaping, CSV formula/concurrency safety, Rich markup, and CLI exit codes."""

from __future__ import annotations

import csv
import io
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

import pytest
import yaml
from click.testing import CliRunner
from rich.console import Console

from packerscope.cli import main
from packerscope.core.enums import ConfidenceLevel, EntropyClass, PackerType
from packerscope.core.models import (
    AnalysisReport,
    EntropyResult,
    FileMetadata,
    PackerVerdict,
    SectionEntropy,
    SectionInfo,
    SignatureMatch,
    UnpackResult,
    YARAMatch,
)
from packerscope.reporters.csv_reporter import _CSV_HEADERS, CSVReporter
from packerscope.reporters.html_reporter import HTMLReporter
from packerscope.reporters.markdown_reporter import MarkdownReporter
from packerscope.reporting.display import (
    print_batch_table,
    print_file_info,
    print_report_summary,
    print_single_report,
)
from tests.helpers.pe_builder import build_minimal_pe

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def hostile_report() -> AnalysisReport:
    """Construct an AnalysisReport populated with hostile XSS/Markdown/Rich payloads."""
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    file_name = "<img src=x onerror=alert(1)>[/].exe"
    file_path = "C:/samples/<script>evil()</script>[/].exe"

    return AnalysisReport(
        file_name=file_name,
        file_path=file_path,
        metadata=FileMetadata(
            file_name=file_name,
            file_path=file_path,
            file_size=4096,
            md5=md5,
            sha1=sha1,
            sha256=sha256,
            imphash="1234567890abcdef1234567890abcdef",
            machine_type="<script>arch()</script>[/]",
        ),
        verdict=PackerVerdict(
            is_packed=True,
            packer=PackerType.UPX,
            confidence=0.92,
            confidence_level=ConfidenceLevel.VERY_HIGH,
            reasons=[
                "</div><script>bad()</script>",
                "Reason with ``` fence and | pipe [/] [bold red]inject",
            ],
            contributing_detectors={"entropy": 0.9, "signatures": 0.95},
        ),
        entropy=EntropyResult(
            whole_file_entropy=7.5,
            whole_file_class=EntropyClass.VERY_HIGH,
            section_entropies=[
                SectionEntropy(
                    name="<!--[/]",
                    entropy=7.5,
                    entropy_class=EntropyClass.VERY_HIGH,
                    offset=0x200,
                    size=0x1000,
                )
            ],
            max_section_entropy=7.5,
            min_section_entropy=7.5,
            mean_section_entropy=7.5,
        ),
        sections=[
            SectionInfo(
                name="<!--[/]|sec",
                virtual_address=0x1000,
                virtual_size=0x1000,
                raw_size=0x1000,
                raw_offset=0x200,
                entropy=7.5,
                entropy_class=EntropyClass.VERY_HIGH,
                is_executable=True,
                is_writable=True,
                is_readable=True,
                size_ratio=1.0,
            )
        ],
        signatures=[
            SignatureMatch(
                signature_name="Sig|Pipe<script>[/]",
                packer_name=PackerType.UPX.value,
                offset=0x200,
                database="peid_userdb",
                ep_only=True,
                confidence=0.9,
            )
        ],
        yara_matches=[
            YARAMatch(
                rule_name="Rule<script>",
                namespace="default",
                description="Desc|Pipe<img src=x>[/]",
                confidence=0.9,
            )
        ],
        unpack_result=UnpackResult(
            success=False,
            strategy_used="native_tool",
            error_message="<script>alert('upx')</script> | ``` [/]",
            unpacker_name="upx_native",
        ),
        errors=["<script>err()</script>"],
        warnings=["<img onerror=warn()>"],
        analysis_duration_seconds=0.05,
    )


class TestHTMLAndMarkdownEscaping:
    """Verify HTML and Markdown reporters neutralize hostile sample strings (H2)."""

    def test_html_reporter_escapes_xss_payloads(
        self, hostile_report: AnalysisReport, tmp_path: Path
    ) -> None:
        out_path = HTMLReporter().generate(hostile_report, tmp_path)
        content = out_path.read_text(encoding="utf-8")

        assert "<script>" not in content
        assert "<img src=x" not in content
        assert "</div><script>" not in content
        assert "<!--[/]" not in content

        assert "&lt;script&gt;" in content
        assert "&lt;img src=x" in content
        assert "&lt;!--[/]" in content

    def test_markdown_reporter_escapes_tables_fences_and_html(
        self, hostile_report: AnalysisReport, tmp_path: Path
    ) -> None:
        out_path = MarkdownReporter().generate(hostile_report, tmp_path)
        content = out_path.read_text(encoding="utf-8")

        # Raw HTML tags must be escaped
        assert "<script>" not in content
        assert "&lt;script&gt;" in content
        assert "<img src=x" not in content
        assert "&lt;img src=x" in content

        # Pipe characters inside section names, signature names, descriptions must be escaped
        assert r"Sig\|Pipe&lt;script&gt;\[/]" in content or r"Sig\|Pipe" in content
        assert r"Desc\|Pipe" in content
        assert r"&lt;!--\[/]\|sec" in content or r"\|sec" in content

        # Triple backticks inside reasons/error_message must be escaped so they cannot break fences
        assert "```" not in content
        assert r"\`\`\`" in content


class TestRichConsoleMarkupEscaping:
    """Verify Rich display helpers do not raise MarkupError on hostile strings (M5)."""

    def test_display_report_and_batch_summary_escape_markup(
        self, hostile_report: AnalysisReport, tmp_path: Path
    ) -> None:
        buf = io.StringIO()
        target_console = Console(file=buf, force_terminal=True)

        # None of these may raise rich.errors.MarkupError
        print_single_report(target_console, hostile_report, detailed_labels=False)
        print_single_report(target_console, hostile_report, detailed_labels=True)
        print_report_summary(target_console, hostile_report)
        print_batch_table(target_console, [hostile_report], total_files=1)

        pe_bytes = build_minimal_pe(section_names=["[/]sec", "[bold"])
        pe_path = tmp_path / "hostile_[bold red].exe"
        pe_path.write_bytes(pe_bytes)
        print_file_info(target_console, pe_path, max_file_size=10 * 1024 * 1024)

        rendered = buf.getvalue()
        assert "PACKED" in rendered


class TestCSVFormulaAndConcurrency:
    """Verify CSVReporter formula injection defense and thread safety (L5, M4b)."""

    @pytest.mark.parametrize(
        "payload",
        [
            "=cmd|' /C calc'!A0",
            "+SUM(1,1)",
            "-1+1",
            "@SUM(1,1)",
            "\t=1",
            "\r=1",
        ],
    )
    def test_csv_formula_injection_prefixed_with_quote(
        self,
        sample_analysis_report: AnalysisReport,
        tmp_path: Path,
        payload: str,
    ) -> None:
        report = sample_analysis_report.model_copy(deep=True)
        report.file_name = payload
        report.file_path = payload
        report.verdict.reasons = [payload]
        report.unpack_result = UnpackResult(
            success=False,
            strategy_used=payload,
            error_message=payload,
        )

        out_path = CSVReporter().generate(report, tmp_path)
        with open(out_path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))

        assert len(rows) == 1
        row = rows[0]
        assert row["file_name"].startswith("'")
        assert row["file_path"].startswith("'")
        assert row["unpack_strategy"].startswith("'")

    def test_csv_reporter_concurrent_writes_thread_safe(
        self, sample_analysis_report: AnalysisReport, tmp_path: Path
    ) -> None:
        reporter = CSVReporter()

        def _write_one(idx: int) -> Path:
            rep = sample_analysis_report.model_copy(deep=True)
            rep.file_name = f"sample_{idx}.exe"
            return reporter.generate(rep, tmp_path)

        with ThreadPoolExecutor(max_workers=32) as pool:
            paths = list(pool.map(_write_one, range(32)))

        csv_path = paths[0]
        assert csv_path.exists()

        with open(csv_path, newline="", encoding="utf-8") as f:
            rows = list(csv.reader(f))

        assert len(rows) == 33  # 1 header + 32 data rows
        expected_cols = len(_CSV_HEADERS)
        for row in rows:
            assert len(row) == expected_cols


class TestCLISizeLimitAndExitCodes:
    """Verify CLI size limits and non-zero exit codes on failures (M7, M8)."""

    def test_cli_info_oversized_file_exits_nonzero(self, tmp_path: Path) -> None:
        pe_path = tmp_path / "oversized.exe"
        pe_path.write_bytes(build_minimal_pe())

        cfg_path = tmp_path / "small_limit.yaml"
        cfg_path.write_text(
            yaml.safe_dump({"max_file_size": 50, "output_dir": str(tmp_path / "out")}),
            encoding="utf-8",
        )

        runner = CliRunner()
        result = runner.invoke(main, ["info", str(pe_path), "-c", str(cfg_path)])
        assert result.exit_code == 1
        assert (
            "exceeds maximum allowed size" in result.output.lower()
            or "error" in result.output.lower()
        )

    def test_cli_scan_oversized_file_exits_nonzero(self, tmp_path: Path) -> None:
        pe_path = tmp_path / "oversized_scan.exe"
        pe_path.write_bytes(build_minimal_pe())

        cfg_path = tmp_path / "small_limit.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "max_file_size": 50,
                    "output_dir": str(tmp_path / "out"),
                    "report_formats": [],
                }
            ),
            encoding="utf-8",
        )

        runner = CliRunner()
        result = runner.invoke(main, ["scan", str(pe_path), "-c", str(cfg_path)])
        assert result.exit_code == 1
        assert "failed" in result.output.lower() or "exceeds" in result.output.lower()

    def test_cli_unpack_failure_exits_nonzero(self, tmp_path: Path) -> None:
        runner = CliRunner()
        result = runner.invoke(main, ["unpack", str(tmp_path / "missing.exe")])
        assert result.exit_code != 0
