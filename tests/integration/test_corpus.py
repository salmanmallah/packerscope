"""End-to-end corpus integration tests for the PackerScope analysis pipeline."""

from __future__ import annotations

from typing import TYPE_CHECKING

from packerscope.config import Config
from packerscope.core.enums import PackerType
from packerscope.orchestrator import Orchestrator
from tests.helpers.pe_builder import build_minimal_pe

if TYPE_CHECKING:
    from pathlib import Path


class TestCorpusIntegration:
    """Full Orchestrator pipeline tests against deterministic PE corpus fixtures (T8)."""

    def test_clean_pe32_corpus_fixture(self, tmp_path: Path) -> None:
        pe_path = tmp_path / "clean_pe32.exe"
        pe_path.write_bytes(build_minimal_pe(is_64bit=False))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        report = Orchestrator(cfg).analyze(pe_path)

        assert report.verdict.is_packed is False
        assert report.verdict.packer == PackerType.NONE
        assert report.errors == []

    def test_clean_pe64_corpus_fixture(self, tmp_path: Path) -> None:
        pe_path = tmp_path / "clean_pe64.exe"
        pe_path.write_bytes(build_minimal_pe(is_64bit=True))

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        report = Orchestrator(cfg).analyze(pe_path)

        assert report.verdict.is_packed is False
        assert report.verdict.packer == PackerType.NONE
        assert report.errors == []

    def test_upx_packed_corpus_fixture(self, tmp_path: Path) -> None:
        upx_stub = bytes.fromhex("60 BE 00 10 40 00 8D BE 00 F0 FF FF 57 83 CD FF EB 10")
        high_entropy_body = bytearray(bytes(range(256)) * 16)
        high_entropy_body[: len(upx_stub)] = upx_stub

        pe_bytes = build_minimal_pe(
            sections=[
                {
                    "name": "UPX0",
                    "data": b"",
                    "vsize": 0x4000,
                    "rsize": 0,
                    "chars": 0xE0000080,  # MEM_EXECUTE | MEM_READ | MEM_WRITE | CNT_UNINITIALIZED_DATA
                },
                {
                    "name": "UPX1",
                    "data": bytes(high_entropy_body),
                    "vsize": 0x1000,
                    "chars": 0xE0000020,  # MEM_EXECUTE | MEM_READ | MEM_WRITE | CNT_CODE
                },
            ],
            ep_section_index=1,
            ep_bytes=upx_stub,
            imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]},
            has_relocations=False,
        )

        pe_path = tmp_path / "upx_packed.exe"
        pe_path.write_bytes(pe_bytes)

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        report = Orchestrator(cfg).analyze(pe_path)

        assert report.verdict.is_packed is True
        assert report.verdict.packer == PackerType.UPX
        assert report.verdict.confidence >= 0.70

    def test_aspack_packed_corpus_fixture(self, tmp_path: Path) -> None:
        aspack_stub = bytes.fromhex("60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01")
        high_entropy_body = bytearray(bytes(range(256)) * 16)
        high_entropy_body[: len(aspack_stub)] = aspack_stub

        pe_bytes = build_minimal_pe(
            sections=[
                {
                    "name": ".text",
                    "data": b"",
                    "vsize": 0x3000,
                    "rsize": 0,
                    "chars": 0xE0000020,
                },
                {
                    "name": ".aspack",
                    "data": bytes(high_entropy_body),
                    "vsize": 0x1000,
                    "chars": 0xE0000020,
                },
            ],
            ep_section_index=1,
            ep_bytes=aspack_stub,
            imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]},
            has_relocations=False,
        )

        pe_path = tmp_path / "aspack_packed.exe"
        pe_path.write_bytes(pe_bytes)

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        report = Orchestrator(cfg).analyze(pe_path)

        assert report.verdict.is_packed is True
        assert report.verdict.packer == PackerType.ASPACK
        assert report.verdict.confidence >= 0.70

    def test_corrupted_mz_corpus_fixture(self, tmp_path: Path) -> None:
        corrupted_path = tmp_path / "corrupted_mz.exe"
        corrupted_path.write_bytes(b"MZ" + b"\x00" * 16)

        cfg = Config(output_dir=tmp_path / "out", report_formats=[])
        report = Orchestrator(cfg).analyze(corrupted_path)

        assert report.verdict.is_packed is False
        assert report.verdict.packer == PackerType.INVALID
        assert len(report.errors) > 0
