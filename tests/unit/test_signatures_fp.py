"""Unit tests for PEiD signature false-positive elimination, YARA rules, and DB linting."""

from __future__ import annotations

import json
import subprocess
from typing import TYPE_CHECKING

import pytest

from packerscope.config import Config
from packerscope.context import PEContext
from packerscope.core.enums import PackerType
from packerscope.detectors.signature_detector import SignatureDetector
from packerscope.orchestrator import Orchestrator
from packerscope.signatures.peid_parser import PEiDParser
from tests.helpers.pe_builder import build_minimal_pe

if TYPE_CHECKING:
    from pathlib import Path


def _run_yara_match(rule_path: Path, sample_path: Path) -> list[str]:
    """Compile and evaluate a YARA rule file against a sample PE.

    Attempts in-process ``yara-python`` first, then falls back to invoking a
    cached Python 3.11 environment with ``yara-python`` via ``uv run``.
    """
    try:
        import yara  # type: ignore[import-untyped]

        rules = yara.compile(filepath=str(rule_path))
        matches = rules.match(str(sample_path))
        return [m.rule for m in matches]
    except ImportError:
        pass

    script = (
        "import json, sys, yara; "
        "rules = yara.compile(filepath=sys.argv[1]); "
        "matches = rules.match(sys.argv[2]); "
        "print(json.dumps([m.rule for m in matches]))"
    )
    try:
        proc = subprocess.run(
            [
                "uv",
                "run",
                "--python",
                "3.11",
                "--with",
                "yara-python",
                "--no-project",
                "python",
                "-c",
                script,
                str(rule_path),
                str(sample_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        pytest.skip(f"Neither in-process yara-python nor uv fallback available: {exc}")

    if proc.returncode != 0:
        pytest.skip(f"uv yara-python fallback unavailable: {proc.stderr.strip()}")

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1]) if lines else []


class TestSignatureFalsePositives:
    """Regression tests for compiler prologue false positives (H4a, H4b, H4c)."""

    def test_vc6_seh_prologue_not_detected_as_armadillo(self, tmp_path: Path) -> None:
        """H4a: Standard MSVC 6.0 SEH prologue must not trigger Armadillo or packed verdict."""
        vc6_ep = (
            bytes.fromhex(
                "55 8B EC 6A FF 68 10 20 40 00 68 20 30 40 00 "
                "64 A1 00 00 00 00 50 64 89 25 00 00 00 00 "
                "83 EC 58 53 56 57 89 65 E8"
            )
            + b"\x90" * 200
        )
        pe_path = tmp_path / "vc6_clean.exe"
        pe_path.write_bytes(build_minimal_pe(ep_bytes=vc6_ep))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        with PEContext(pe_path, config=cfg) as ctx:
            assert ctx.initialize() is True
            det_res = SignatureDetector(signatures_dir=cfg.signatures_dir).detect(ctx)
            assert det_res.is_packed is False
            assert det_res.packer_hint != PackerType.ARMADILLO
            assert all("armadillo" not in m.signature_name.lower() for m in ctx.signature_matches)

        report = Orchestrator(cfg).analyze(pe_path)
        assert report.verdict.is_packed is False
        assert report.verdict.packer == PackerType.NONE

    def test_delphi_prologue_not_detected_as_enigma(self, tmp_path: Path) -> None:
        """H4b: Standard Borland Delphi startup prologue must not trigger Enigma or packed verdict."""
        delphi_ep = bytes.fromhex("55 8B EC 83 C4 F0 B8 00 10 40 00 E8 10 00 00 00") + b"\x90" * 200
        pe_path = tmp_path / "delphi_clean.exe"
        pe_path.write_bytes(build_minimal_pe(ep_bytes=delphi_ep))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        with PEContext(pe_path, config=cfg) as ctx:
            assert ctx.initialize() is True
            det_res = SignatureDetector(signatures_dir=cfg.signatures_dir).detect(ctx)
            assert det_res.is_packed is False
            assert det_res.packer_hint != PackerType.ENIGMA
            assert all(
                "enigma" not in m.signature_name.short
                if hasattr(m.signature_name, "short")
                else "enigma" not in m.signature_name.lower()
                for m in ctx.signature_matches
            )

        report = Orchestrator(cfg).analyze(pe_path)
        assert report.verdict.is_packed is False
        assert report.verdict.packer == PackerType.NONE

    def test_obsidium_short_signature_removed(self, tmp_path: Path) -> None:
        """H4c: Short 5-fixed-byte Obsidium pattern must not match."""
        short_obsidium_ep = bytes.fromhex("EB 02 12 34 E8 00 00 00 00") + b"\x90" * 200
        pe_path = tmp_path / "obsidium_short_fp.exe"
        pe_path.write_bytes(build_minimal_pe(ep_bytes=short_obsidium_ep))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        with PEContext(pe_path, config=cfg) as ctx:
            assert ctx.initialize() is True
            det_res = SignatureDetector(signatures_dir=cfg.signatures_dir).detect(ctx)
            assert det_res.is_packed is False
            assert det_res.packer_hint != PackerType.OBSIDIUM
            assert not ctx.signature_matches

    def test_upack_winupack_deduplicated_single_match(self, tmp_path: Path) -> None:
        """H4c: UPack/WinUpack v0.39 produces a single signature match and maps to PackerType.UPACK."""
        upack_ep = bytes.fromhex("BE 11 22 33 44 AD 8B F8 95 AD 91 F3 A5 AD") + b"\x90" * 200
        pe_path = tmp_path / "upack_sample.exe"
        pe_path.write_bytes(build_minimal_pe(ep_bytes=upack_ep))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        with PEContext(pe_path, config=cfg) as ctx:
            assert ctx.initialize() is True
            det_res = SignatureDetector(signatures_dir=cfg.signatures_dir).detect(ctx)
            assert det_res.is_packed is True
            assert det_res.packer_hint == PackerType.UPACK
            assert len(ctx.signature_matches) == 1
            assert ctx.signature_matches[0].signature_name == "UPack/WinUpack v0.39"


class TestPEiDParserAndDeduplication:
    """Tests for PEiDParser hardening (H4d), single-load deduplication (M2), and DB lint (T6)."""

    def test_peid_parser_keeps_first_signature_on_duplicate_key(self, tmp_path: Path) -> None:
        """H4d: If a PEiD stanza has two 'signature =' lines, keep the first and ignore the second."""
        db_file = tmp_path / "dup_userdb.txt"
        db_file.write_text(
            "[TestPacker v1.0]\n"
            "signature = 60 E8 00 00 00 00 5D 83 ED 06\n"
            "signature = 55 8B EC 83 EC 10 53 56 57 00\n"
            "ep_only = true\n",
            encoding="utf-8",
        )
        sigs = PEiDParser(db_file).load()
        assert len(sigs) == 1
        assert sigs[0].name == "TestPacker v1.0"
        assert sigs[0].pattern == [0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5D, 0x83, 0xED, 0x06]

    def test_signature_detector_loads_signatures_once(self) -> None:
        """M2: SignatureDetector._load_signatures deduplicates search directories."""
        cfg = Config()
        det = SignatureDetector(signatures_dir=cfg.signatures_dir)
        loaded = det._load_signatures()
        expected = PEiDParser(cfg.signatures_dir / "peid_userdb.txt").load()
        assert len(loaded) == len(expected)

    def test_peid_userdb_lint(self) -> None:
        """T6: Every signature in peid_userdb.txt meets minimum length, specificity, uniqueness, and mapping."""
        db_path = Config().signatures_dir / "peid_userdb.txt"
        sigs = PEiDParser(db_path).load()
        assert len(sigs) > 0

        seen_patterns: dict[tuple[int | None, ...], str] = {}
        for sig in sigs:
            assert len(sig.pattern) >= 6, f"Signature '{sig.name}' is shorter than 6 bytes"
            non_wildcard = sum(1 for b in sig.pattern if b is not None)
            assert non_wildcard >= 4, (
                f"Signature '{sig.name}' has only {non_wildcard} fixed bytes (< 4)"
            )

            pat_key = tuple(sig.pattern)
            assert pat_key not in seen_patterns, (
                f"Duplicate pattern between '{sig.name}' and '{seen_patterns[pat_key]}'"
            )
            seen_patterns[pat_key] = sig.name

            mapped = SignatureDetector._name_to_packer(sig.name)
            assert mapped not in (PackerType.NONE, PackerType.UNKNOWN), (
                f"Signature '{sig.name}' did not map to a specific PackerType (got {mapped})"
            )


class TestYARARulesSectionHeaderChecks:
    """Verify YARA rules check PE section headers rather than raw body strings (H4e)."""

    def test_common_packers_yar_uses_pe_module(self) -> None:
        yar_path = Config().yara_rules_dir / "packers" / "common_packers.yar"
        content = yar_path.read_text(encoding="utf-8")
        assert 'import "pe"' in content
        assert "pe.sections" in content

    def test_yara_does_not_match_packer_strings_in_rdata_body(self, tmp_path: Path) -> None:
        yar_path = Config().yara_rules_dir / "packers" / "common_packers.yar"
        rdata_strings = (
            b"UPX0\x00UPX1\x00.pec1\x00.pec2\x00.aspack\x00"
            b".MPRESS1\x00.vmp0\x00.enigma1\x00.petite\x00.nsp0\x00"
        )
        pe_bytes = build_minimal_pe(
            sections=[
                {
                    "name": ".text",
                    "data": b"\x55\x8b\xec\x83\xec\x10\x53\x56\x57\x33\xc0\x5f\x5e\x5b\x8b\xe5\x5d\xc3"
                    + b"\x90" * 500,
                    "chars": 0x60000020,
                },
                {
                    "name": ".rdata",
                    "data": rdata_strings + b"\x00" * 400,
                    "chars": 0x40000040,
                },
            ]
        )
        sample_path = tmp_path / "clean_with_packer_strings.exe"
        sample_path.write_bytes(pe_bytes)

        matched_rules = _run_yara_match(yar_path, sample_path)
        assert matched_rules == []

    def test_yara_matches_actual_pec1_section_header(self, tmp_path: Path) -> None:
        yar_path = Config().yara_rules_dir / "packers" / "common_packers.yar"
        pe_bytes = build_minimal_pe(
            sections=[
                {
                    "name": ".pec1",
                    "data": b"\x90" * 1024,
                    "chars": 0x60000020,
                }
            ]
        )
        sample_path = tmp_path / "pecompact_section.exe"
        sample_path.write_bytes(pe_bytes)

        matched_rules = _run_yara_match(yar_path, sample_path)
        assert "PECompact_packed" in matched_rules
