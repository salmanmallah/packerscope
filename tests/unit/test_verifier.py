"""Unit tests for UnpackVerifier."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

from packerscope.config import Config
from packerscope.context import PEContext
from packerscope.core.models import VerificationResult
from packerscope.verification.verifier import UnpackVerifier
from tests.helpers.pe_builder import build_minimal_pe


class TestUnpackVerifier:
    """Test suite for post-unpack verification checks."""

    def test_verify_invalid_pe_unpacked(self, tmp_path: Path):
        """Verify handling of invalid unpacked PE output."""
        sample = tmp_path / "original.exe"
        sample.write_bytes(build_minimal_pe())

        unpacked = tmp_path / "corrupt_unpacked.exe"
        unpacked.write_bytes(b"CORRUPT_BYTES")

        verifier = UnpackVerifier()
        with PEContext(sample) as ctx:
            res = verifier.verify(ctx, unpacked)
            assert isinstance(res, VerificationResult)
            assert not res.is_valid_pe
            assert res.checks_passed == 0

    @patch("pefile.PE")
    @patch("packerscope.verification.verifier.calculate_entropy")
    def test_verify_valid_unpacked_success(self, mock_calc_entropy, mock_pe_class, tmp_path: Path):
        """Verify successful check evaluation when entropy is reduced and PE is valid."""
        mock_pe = MagicMock()
        mock_pe_class.return_value = mock_pe

        # Unpacked entropy lower than original
        mock_calc_entropy.return_value = 4.0

        sample = tmp_path / "original.exe"
        sample.write_bytes(build_minimal_pe())

        unpacked = tmp_path / "unpacked.exe"
        unpacked.write_bytes(build_minimal_pe())

        verifier = UnpackVerifier()
        with PEContext(sample) as ctx:
            ctx.entropy = MagicMock(whole_file_entropy=7.5)
            ctx.imports = MagicMock(total_imports=2)

            res = verifier.verify(ctx, unpacked)
            assert res.is_valid_pe
            assert res.entropy_reduced
            assert res.checks_passed >= 2

    def test_verify_real_minimal_pe_and_high_entropy_section_detection(self, tmp_path: Path):
        """Verify UnpackVerifier against real minimal PEs and high-entropy section check."""
        sample = tmp_path / "packed_orig.exe"
        sample.write_bytes(build_minimal_pe(imports={"KERNEL32.dll": ["LoadLibraryA"]}))

        clean_unpacked = tmp_path / "clean_unpacked.exe"
        clean_unpacked.write_bytes(build_minimal_pe())

        high_ent_unpacked = tmp_path / "high_ent_unpacked.exe"
        high_ent_unpacked.write_bytes(
            build_minimal_pe(
                sections=[{"name": ".text", "data": os.urandom(4096), "chars": 0x60000020}]
            )
        )

        cfg = Config(output_dir=tmp_path, entry_point_bytes=128)
        verifier = UnpackVerifier()
        with PEContext(sample, config=cfg) as ctx:
            assert ctx.initialize() is True
            ctx.entropy = MagicMock(whole_file_entropy=7.6)
            ctx.imports = MagicMock(total_imports=1)

            res_clean = verifier.verify(ctx, clean_unpacked)
            assert res_clean.is_valid_pe
            assert res_clean.entropy_reduced
            assert res_clean.iat_restored
            assert res_clean.sections_normal is True
            assert res_clean.comparison["ep_bytes_checked"] == 128

            res_high = verifier.verify(ctx, high_ent_unpacked)
            assert res_high.is_valid_pe
            assert res_high.sections_normal is False
