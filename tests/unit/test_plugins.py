"""Unit tests for PackerScope PluginManager."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from packerscope.config import Config
from packerscope.core.enums import PackerType, ReportFormat
from packerscope.plugin_manager import PluginManager


class TestPluginManager:
    """Test suite for plugin discovery and registration."""

    def test_builtin_plugins_discovery(self):
        """Verify built-in detectors, unpackers, and reporters are registered."""
        config = Config()
        pm = PluginManager(config)
        pm.discover_plugins()

        detectors = pm.get_detectors()
        assert len(detectors) >= 6  # Entropy, Section, IAT, EntryPoint, Structure, Heuristic, etc.

        # Verify priority sorting (lower numerical priority runs first)
        priorities = [d.priority for d in detectors]
        assert priorities == sorted(priorities)

    def test_get_unpackers_for_packer(self, tmp_path: Path):
        """Verify unpacker lookup by PackerType."""
        fake_upx = tmp_path / "upx.exe"
        fake_upx.write_bytes(b"MZ")
        config = Config(output_dir=tmp_path, upx_path=fake_upx)
        pm = PluginManager(config)
        pm.discover_plugins()

        generic_unpackers = pm.get_unpackers_for(PackerType.GENERIC_PACKED)
        assert len(generic_unpackers) >= 1
        assert any(u.name == "generic_static" for u in generic_unpackers)

        upx_unpackers = pm.get_unpackers_for(PackerType.UPX)
        assert len(upx_unpackers) >= 1
        assert any(u.name == "upx_native" for u in upx_unpackers)

    def test_external_plugin_discovery(self, tmp_path: Path):
        """L3: External plugin .py in extra_dirs/detectors is discovered and registered."""
        det_dir = tmp_path / "detectors"
        det_dir.mkdir(parents=True)
        plugin_code = (
            "from packerscope.core.enums import DetectionMethod\n"
            "from packerscope.core.interfaces import BaseDetector\n"
            "from packerscope.core.models import DetectionResult\n\n"
            "class ExternalDetector(BaseDetector):\n"
            "    name = 'ext_plugin_det'\n"
            "    description = 'External test detector'\n"
            "    priority = 55\n"
            "    def detect(self, ctx):\n"
            "        return DetectionResult.empty(self.name, DetectionMethod.HEURISTIC)\n\n"
            "def register(plugin_manager):\n"
            "    plugin_manager.register_detector(ExternalDetector())\n"
        )
        (det_dir / "my_plugin.py").write_text(plugin_code, encoding="utf-8")

        config = Config(output_dir=tmp_path)
        pm = PluginManager(config)
        pm.discover_plugins(extra_dirs=[tmp_path])

        names = [d.name for d in pm.get_detectors()]
        assert "ext_plugin_det" in names

    def test_plugins_disabled_skips_configured_plugins_dir(self, tmp_path: Path):
        """L4: When plugins_enabled is False, plugins_dir is not scanned."""
        det_dir = tmp_path / "detectors"
        det_dir.mkdir(parents=True)
        plugin_code = (
            "from packerscope.core.enums import DetectionMethod\n"
            "from packerscope.core.interfaces import BaseDetector\n"
            "from packerscope.core.models import DetectionResult\n\n"
            "class DisabledExternalDetector(BaseDetector):\n"
            "    name = 'disabled_ext_det'\n"
            "    description = 'Should not load'\n"
            "    priority = 55\n"
            "    def detect(self, ctx):\n"
            "        return DetectionResult.empty(self.name, DetectionMethod.HEURISTIC)\n\n"
            "def register(plugin_manager):\n"
            "    plugin_manager.register_detector(DisabledExternalDetector())\n"
        )
        (det_dir / "my_plugin.py").write_text(plugin_code, encoding="utf-8")

        config = Config(output_dir=tmp_path, plugins_enabled=False, plugins_dir=tmp_path)
        pm = PluginManager(config)
        pm.discover_plugins()

        names = [d.name for d in pm.get_detectors()]
        assert "disabled_ext_det" not in names

    def test_get_reporters(self):
        """Verify reporters for all supported formats are available."""
        config = Config()
        pm = PluginManager(config)
        pm.discover_plugins()

        for fmt in [ReportFormat.JSON, ReportFormat.CSV, ReportFormat.MARKDOWN, ReportFormat.HTML]:
            reporter = pm.get_reporter(fmt)
            assert reporter is not None
            assert reporter.format == fmt

    def test_get_verifier(self):
        """Verify unpack verification engine is registered."""
        config = Config()
        pm = PluginManager(config)
        pm.discover_plugins()

        verifier = pm.get_verifier()
        assert verifier is not None
