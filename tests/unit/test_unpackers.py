"""Unit tests for PackerScope unpackers."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from packerscope.config import Config
from packerscope.context import PEContext
from packerscope.core.enums import ConfidenceLevel, PackerType, UnpackStrategy
from packerscope.core.models import PackerVerdict, UnpackResult
from packerscope.orchestrator import Orchestrator
from packerscope.unpackers.dynamic_unpacker import DynamicUnpacker
from packerscope.unpackers.generic_unpacker import GenericStaticUnpacker
from packerscope.unpackers.upx_unpacker import UPXUnpacker
from tests.helpers.pe_builder import build_minimal_pe


class TestUnpackers:
    """Test suite for unpacking engines."""

    def test_upx_unpacker_unavailable_handling(self, tmp_path: Path):
        """Verify UPXUnpacker gracefully fails when UPX is not installed."""
        unpacker = UPXUnpacker()
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())
        output = tmp_path / "unpacked.exe"

        with patch.object(unpacker, "is_available", return_value=False):
            with PEContext(sample) as ctx:
                result = unpacker.unpack(ctx, output)
                assert not result.success
                assert "not found" in result.error_message.lower()

    @patch("subprocess.run")
    def test_upx_unpacker_success(self, mock_run, tmp_path: Path):
        """H1: Verify UPXUnpacker uses absolute executable path and handles success."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "Unpacked 1 file."
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        fake_upx = tmp_path / "upx.exe"
        fake_upx.write_bytes(b"MZ")
        unpacker = UPXUnpacker(upx_path=fake_upx)
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())
        output = tmp_path / "unpacked.exe"

        with PEContext(sample) as ctx:
            result = unpacker.unpack(ctx, output, timeout=42)
            assert result.success
            assert result.strategy_used == UnpackStrategy.NATIVE_TOOL.value
            assert result.unpacked_path == str(output)
            argv0 = mock_run.call_args[0][0][0]
            assert Path(argv0).is_absolute()
            assert argv0 != "upx"
            assert mock_run.call_args.kwargs["timeout"] == 42

    @patch("subprocess.run")
    def test_upx_unpacker_failure(self, mock_run, tmp_path: Path):
        """Verify UPXUnpacker handles subprocess failure properly."""
        mock_proc = MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = ""
        mock_proc.stderr = "CantUnpackException: not packed by UPX"
        mock_run.return_value = mock_proc

        fake_upx = tmp_path / "upx.exe"
        fake_upx.write_bytes(b"MZ")
        unpacker = UPXUnpacker(upx_path=fake_upx)
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())
        output = tmp_path / "unpacked.exe"

        with PEContext(sample) as ctx:
            result = unpacker.unpack(ctx, output)
            assert not result.success
            assert "CantUnpackException" in result.error_message

    def test_upx_rejects_cwd_binary_from_which(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """H1: shutil.which resolving inside Path.cwd() is rejected for CWD-hijack safety."""
        monkeypatch.chdir(tmp_path)
        cwd_upx = tmp_path / "upx.exe"
        cwd_upx.write_bytes(b"MZ")

        unpacker = UPXUnpacker()
        with patch("shutil.which", return_value=str(cwd_upx)):
            assert unpacker.resolve_executable() is None
            assert unpacker.is_available() is False

    @patch("subprocess.run")
    def test_orchestrator_passes_unpack_timeout_to_upx(self, mock_run, tmp_path: Path):
        """M9: Config.unpack_timeout is forwarded to UPX subprocess.run(timeout=...)."""
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "Unpacked 1 file."
        mock_proc.stderr = ""
        mock_run.return_value = mock_proc

        fake_upx = tmp_path / "upx.exe"
        fake_upx.write_bytes(b"MZ")
        sample = tmp_path / "sample.exe"
        sample.write_bytes(build_minimal_pe())

        cfg = Config(
            output_dir=tmp_path,
            upx_path=fake_upx,
            unpack_timeout=42,
            enable_unpack=True,
            enable_verification=False,
            report_formats=[],
        )
        orch = Orchestrator(cfg)
        orch.initialize()

        with PEContext(sample, config=cfg) as ctx:
            assert ctx.initialize() is True
            ctx.verdict = PackerVerdict(
                is_packed=True,
                packer=PackerType.UPX,
                confidence=0.95,
                confidence_level=ConfidenceLevel.VERY_HIGH,
            )
            orch._run_unpacking(ctx)
            assert mock_run.called
            assert mock_run.call_args.kwargs["timeout"] == 42

    def test_generic_static_unpacker_rejects_corrupt_mz_overlay(self, tmp_path: Path):
        """M6: Overlay starting with MZ followed by garbage is rejected and not written."""
        pe_bytes = build_minimal_pe(overlay=b"MZ" + b"\xff" * 512)
        sample = tmp_path / "garbage_overlay.exe"
        sample.write_bytes(pe_bytes)
        output = tmp_path / "unpacked_garbage.exe"

        unpacker = GenericStaticUnpacker()
        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = unpacker.unpack(ctx, output)
            assert not result.success
            assert not output.exists()

    def test_generic_static_unpacker_extracts_valid_pe_overlay(self, tmp_path: Path):
        """M6: Overlay containing a valid PE image is extracted and written to output."""
        inner_pe = build_minimal_pe()
        pe_bytes = build_minimal_pe(overlay=inner_pe)
        sample = tmp_path / "valid_overlay.exe"
        sample.write_bytes(pe_bytes)
        output = tmp_path / "unpacked_valid.exe"

        unpacker = GenericStaticUnpacker()
        with PEContext(sample) as ctx:
            assert ctx.initialize() is True
            result = unpacker.unpack(ctx, output)
            assert result.success
            assert output.exists()
            assert output.read_bytes() == inner_pe

    def test_generic_static_unpacker_invalid_pe(self, tmp_path: Path):
        """Verify GenericStaticUnpacker rejects unparsed / invalid PE."""
        unpacker = GenericStaticUnpacker()
        sample = tmp_path / "invalid.exe"
        sample.write_bytes(b"NON_PE")
        output = tmp_path / "unpacked.exe"

        with PEContext(sample) as ctx:
            result = unpacker.unpack(ctx, output)
            assert not result.success
            assert "Invalid PE" in result.error_message

    def test_generic_static_unpacker_no_extractable_payload(self, tmp_path: Path):
        """Verify GenericStaticUnpacker returns false when no valid overlay/decompression exists."""
        unpacker = GenericStaticUnpacker()
        sample = tmp_path / "sample.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 100)
        output = tmp_path / "unpacked.exe"

        with PEContext(sample) as ctx:
            ctx.pe = MagicMock()
            ctx.pe.is_valid = True
            ctx.pe.has_overlay = False

            result = unpacker.unpack(ctx, output)
            assert not result.success
            assert "no extractable payload" in result.error_message.lower()

    def test_dynamic_unpacker_not_implemented(self, tmp_path: Path):
        """Verify DynamicUnpacker returns appropriate status for placeholder."""
        unpacker = DynamicUnpacker()
        sample = tmp_path / "sample.exe"
        sample.write_bytes(b"MZ" + b"\x00" * 100)
        output = tmp_path / "unpacked.exe"

        with PEContext(sample) as ctx:
            result = unpacker.unpack(ctx, output)
            assert not result.success
            assert (
                "backend" in result.error_message.lower() or "not" in result.error_message.lower()
            )

    def test_generic_static_unpacker_safe_decompression(self, tmp_path: Path):
        """Verify _decompressors return capped results safely."""
        import zlib

        from packerscope.unpackers.generic_unpacker import GenericStaticUnpacker

        compressed = zlib.compress(b"MZ" + b"A" * 1000)
        unpacker = GenericStaticUnpacker()
        decompressors = list(unpacker._decompressors())
        assert len(decompressors) >= 1
        _name, fn = decompressors[0]
        res = fn(compressed)
        assert res.startswith(b"MZ")
