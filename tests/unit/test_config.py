"""Tests for PackerScope configuration and context."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from packerscope.config import Config, DetectorConfig, EntropyThresholds, HeuristicWeights
from packerscope.core.enums import ReportFormat


class TestEntropyThresholds:
    """Tests for EntropyThresholds configuration."""

    def test_defaults(self):
        t = EntropyThresholds()
        assert t.low_max == 4.0
        assert t.medium_max == 6.5
        assert t.high_max == 7.2
        assert t.very_high_max == 8.0


class TestConfig:
    """Tests for Config class."""

    def test_default_values(self):
        config = Config()
        assert config.max_file_size == 100 * 1024 * 1024
        assert config.max_workers == 4
        assert config.enable_unpack is False
        assert config.enable_verification is True
        assert config.upx_path is None
        assert config.plugins_enabled is True
        assert config.plugins_dir == Path.home() / ".packerscope" / "plugins"

    def test_upx_path_override(self):
        custom_upx = Path("C:/tools/upx.exe")
        config = Config(upx_path=custom_upx)
        assert config.upx_path == custom_upx

    def test_plugins_dir_never_in_cwd(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.chdir(tmp_path)
        config = Config()
        assert config.plugins_dir == Path.home() / ".packerscope" / "plugins"
        assert config.plugins_dir.resolve() != (tmp_path / "plugins").resolve()

    def test_entry_point_bytes_validation(self):
        with pytest.raises(ValidationError):
            Config(entry_point_bytes=0)
        with pytest.raises(ValidationError):
            Config(entry_point_bytes=-1)

    def test_unpack_timeout_validation(self):
        with pytest.raises(ValidationError):
            Config(unpack_timeout=0)
        with pytest.raises(ValidationError):
            Config(unpack_timeout=-5)

    def test_max_workers_validation(self):
        config = Config(max_workers=0)
        assert config.max_workers == 1

        config = Config(max_workers=100)
        assert config.max_workers == 32

    def test_report_formats_default(self):
        config = Config()
        assert ReportFormat.JSON in config.report_formats

    def test_ensure_directories(self, tmp_path):
        config = Config(output_dir=tmp_path / "test_output")
        config.ensure_directories()
        assert (tmp_path / "test_output").exists()
        assert (tmp_path / "test_output" / "reports").exists()
        assert (tmp_path / "test_output" / "unpacked").exists()

    def test_default_paths_resolve_to_package_root(self):
        config = Config()
        assert config.signatures_dir.is_absolute() or "signatures" in str(config.signatures_dir)
        assert config.unpack_timeout == 60

    def test_yaml_roundtrip(self, tmp_path):
        config = Config(max_workers=8, unpack_timeout=120)
        yaml_file = tmp_path / "config.yaml"
        config.to_yaml(yaml_file)

        assert yaml_file.exists()
        loaded = Config.from_yaml(yaml_file)
        assert loaded.max_workers == 8
        assert loaded.unpack_timeout == 120


class TestHeuristicWeights:
    """Tests for HeuristicWeights configuration."""

    def test_default_weights(self):
        w = HeuristicWeights()
        assert w.high_entropy == 25
        assert w.signature_match == 30
        assert w.compressed_resources == 5

    def test_max_score_sum(self):
        w = HeuristicWeights()
        assert w.max_score == 196
        assert w.max_score == sum(getattr(w, f) for f in HeuristicWeights.model_fields)


class TestDetectorConfig:
    """Tests for DetectorConfig."""

    def test_all_enabled_by_default(self):
        dc = DetectorConfig()
        assert dc.entropy is True
        assert dc.sections is True
        assert dc.iat is True
        assert dc.entrypoint is True
        assert dc.pe_structure is True
        assert dc.signatures is True
        assert dc.yara is True
        assert dc.heuristic is True
