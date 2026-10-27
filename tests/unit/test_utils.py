"""Unit tests for PackerScope utility modules."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import PropertyMock, patch

from packerscope.core.enums import EntropyClass
from packerscope.utils.entropy import calculate_entropy, classify_entropy
from packerscope.utils.hasher import FileHasher
from packerscope.utils.pe_parser import PEParser
from tests.helpers.pe_builder import build_minimal_pe

# ── Entropy Tests ──────────────────────────────────────────────────────────


class TestCalculateEntropy:
    """Tests for Shannon entropy calculation."""

    def test_empty_data_returns_zero(self):
        assert calculate_entropy(b"") == 0.0

    def test_single_byte_returns_zero(self):
        assert calculate_entropy(b"\x00") == 0.0

    def test_uniform_distribution_is_eight(self):
        data = bytes(range(256))
        ent = calculate_entropy(data)
        assert abs(ent - 8.0) < 0.01

    def test_repeated_byte_is_zero(self):
        data = b"\xaa" * 1024
        assert calculate_entropy(data) == 0.0

    def test_two_values_equally_distributed(self):
        data = b"\x00\xff" * 512
        ent = calculate_entropy(data)
        assert abs(ent - 1.0) < 0.01

    def test_high_entropy_random_like_data(self):
        data = os.urandom(4096)
        ent = calculate_entropy(data)
        assert ent > 7.5


class TestClassifyEntropy:
    """Tests for entropy classification using core EntropyClass."""

    def test_low_entropy(self):
        result = classify_entropy(2.0)
        assert result is EntropyClass.LOW

    def test_medium_entropy(self):
        result = classify_entropy(4.5)
        assert result is EntropyClass.MEDIUM

    def test_high_entropy(self):
        result = classify_entropy(6.5)
        assert result is EntropyClass.HIGH

    def test_very_high_entropy(self):
        result = classify_entropy(7.5)
        assert result is EntropyClass.VERY_HIGH

    def test_boundary_low_medium(self):
        # 3.5 is at the boundary — from_value uses < 3.5 for LOW
        result = classify_entropy(3.5)
        assert result in (EntropyClass.LOW, EntropyClass.MEDIUM)

    def test_zero_is_low(self):
        result = classify_entropy(0.0)
        assert result is EntropyClass.LOW

    def test_canonical_6_2_and_7_3(self):
        """M1: 6.2 classifies as MEDIUM and 7.3 classifies as VERY_HIGH."""
        assert classify_entropy(6.2) is EntropyClass.MEDIUM
        assert classify_entropy(7.3) is EntropyClass.VERY_HIGH


# ── Hasher Tests ───────────────────────────────────────────────────────────


class TestFileHasher:
    """Tests for hash computation."""

    def test_compute_all_returns_three_hashes(self):
        result = FileHasher.compute_all(b"hello world")
        assert "md5" in result
        assert "sha1" in result
        assert "sha256" in result

    def test_md5_is_correct(self):
        md5 = FileHasher.compute_md5(b"hello world")
        assert md5 == "5eb63bbbe01eeed093cb22bb8f5acdc3"

    def test_sha256_is_correct(self):
        sha256 = FileHasher.compute_sha256(b"hello world")
        assert sha256 == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"

    def test_sha1_is_correct(self):
        sha1 = FileHasher.compute_sha1(b"hello world")
        assert sha1 == "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"

    def test_empty_data_hashes(self):
        result = FileHasher.compute_all(b"")
        assert len(result["md5"]) == 32
        assert len(result["sha256"]) == 64

    def test_ssdeep_returns_string(self):
        result = FileHasher.compute_ssdeep(b"test data" * 100)
        assert isinstance(result, str)


class TestAnalysisPool:
    """Tests for AnalysisPool worker safety clamping."""

    def test_worker_clamp_large_values(self):
        from packerscope.utils.concurrency import AnalysisPool

        pool = AnalysisPool(max_workers=100)
        assert pool._max_workers == 16

    def test_worker_normal_values(self):
        from packerscope.utils.concurrency import AnalysisPool

        pool = AnalysisPool(max_workers=4)
        assert pool._max_workers == 4


class TestPEParser:
    """Tests for PEParser caching, on-demand section_data, and entry_point_data."""

    def test_sections_cached_and_section_data_on_demand(self, tmp_path: Path):
        """M7: PEParser.sections is cached, SectionData.data is empty, section_data(0) returns bytes."""
        pe_bytes = build_minimal_pe()
        sample = tmp_path / "sample.exe"
        sample.write_bytes(pe_bytes)

        with PEParser(sample, raw_data=pe_bytes) as parser:
            parser.load()
            assert parser.is_valid
            assert parser.sections is parser.sections
            assert len(parser.sections) >= 1
            for sec in parser.sections:
                assert sec.data == b""
            raw_sec0 = parser.section_data(0)
            assert isinstance(raw_sec0, bytes)
            assert len(raw_sec0) > 0

    def test_entry_point_data_at_offset_zero(self, tmp_path: Path):
        """L2: When entry_point_offset == 0, entry_point_data returns bytes starting with MZ."""
        pe_bytes = build_minimal_pe()
        sample = tmp_path / "sample.exe"
        sample.write_bytes(pe_bytes)

        with PEParser(sample, raw_data=pe_bytes) as parser:
            parser.load()
            with patch.object(
                PEParser, "entry_point_offset", new_callable=PropertyMock
            ) as mock_off:
                mock_off.return_value = 0
                ep = parser.entry_point_data(64)
                assert ep.startswith(b"MZ")
                assert len(ep) == 64
