"""UPX unpacker for PackerScope.

Invokes the native ``upx -d`` command to decompress UPX-packed executables.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

from packerscope.core.enums import PackerType, UnpackStrategy
from packerscope.core.interfaces import BaseUnpacker
from packerscope.core.models import UnpackResult
from packerscope.utils.logger import get_logger

if TYPE_CHECKING:
    from packerscope.context import PEContext

logger = get_logger(__name__)


class UPXUnpacker(BaseUnpacker):
    """Unpack UPX-compressed executables using the native UPX tool.

    Attempts to invoke ``upx -d`` on the target file. Copies the file
    to the output path before decompression to preserve the original.
    """

    name: str = "upx_native"
    supported_packers: list[PackerType] = [PackerType.UPX]
    priority: int = 10

    def __init__(self, upx_path: Path | None = None) -> None:
        self._upx_path_override: Path | None = Path(upx_path) if upx_path is not None else None

    def resolve_executable(self) -> str | None:
        """Resolve the UPX executable to a verified absolute path.

        Never returns a bare command name or a relative path.
        """
        if self._upx_path_override is not None:
            p = Path(self._upx_path_override)
            return str(p) if p.is_absolute() and p.is_file() else None
        w = shutil.which("upx")
        if not w:
            return None
        w_path = Path(w)
        # Reject relative paths or CWD-resolved hits from shutil.which
        if not w_path.is_absolute():
            return None
        resolved = w_path.resolve()
        if not resolved.is_absolute():
            return None
        try:
            if resolved.parent == Path.cwd().resolve():
                return None
        except Exception:
            pass
        return str(resolved)

    def is_available(self) -> bool:
        """Check if a verified ``upx`` binary is available."""
        return self.resolve_executable() is not None

    def unpack(self, ctx: PEContext, output_path: Path, timeout: int = 60) -> UnpackResult:
        """Unpack using ``upx -d``.

        Args:
            ctx: Analysis context.
            output_path: Where to write the unpacked file.
            timeout: Subprocess timeout in seconds.

        Returns:
            UnpackResult indicating success or failure.
        """
        start = time.monotonic()

        exe = self.resolve_executable()
        if not self.is_available() or exe is None:
            return UnpackResult(
                success=False,
                strategy_used=UnpackStrategy.NATIVE_TOOL.value,
                error_message="UPX binary not found on PATH",
                duration_seconds=time.monotonic() - start,
                unpacker_name=self.name,
            )

        # Run UPX decompression directly to output_path
        try:
            result = subprocess.run(
                [exe, "-d", "-o", str(output_path), "--force", str(ctx.file_path)],
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            if result.returncode == 0:
                logger.info("upx_unpack_success", output=str(output_path))
                return UnpackResult(
                    success=True,
                    strategy_used=UnpackStrategy.NATIVE_TOOL.value,
                    unpacked_path=str(output_path),
                    duration_seconds=time.monotonic() - start,
                    unpacker_name=self.name,
                )
            else:
                error = result.stderr.strip() or result.stdout.strip()
                logger.warning("upx_unpack_failed", error=error)
                # Clean up failed output
                if output_path.exists():
                    output_path.unlink()
                return UnpackResult(
                    success=False,
                    strategy_used=UnpackStrategy.NATIVE_TOOL.value,
                    error_message=f"UPX returned error: {error}",
                    duration_seconds=time.monotonic() - start,
                    unpacker_name=self.name,
                )

        except subprocess.TimeoutExpired:
            if output_path.exists():
                output_path.unlink()
            return UnpackResult(
                success=False,
                strategy_used=UnpackStrategy.NATIVE_TOOL.value,
                error_message=f"UPX process timed out ({timeout}s)",
                duration_seconds=time.monotonic() - start,
                unpacker_name=self.name,
            )
        except Exception as e:
            if output_path.exists():
                output_path.unlink()
            return UnpackResult(
                success=False,
                strategy_used=UnpackStrategy.NATIVE_TOOL.value,
                error_message=str(e),
                duration_seconds=time.monotonic() - start,
                unpacker_name=self.name,
            )
