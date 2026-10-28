"""Heuristic detection engine for PackerScope.

Implements a weighted composite scoring system that aggregates results
from all prior detectors into a final packing confidence score and
packer identification verdict.

The heuristic engine runs LAST in the detection pipeline (highest priority
number) so it can access all prior detection results via the PEContext.

Design Pattern: Strategy (weights are configurable)
    The weight of each feature is configurable via ``Config.heuristic_weights``,
    allowing users to tune the engine for their specific malware corpus.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from packerscope.config import HeuristicWeights
from packerscope.core.enums import (
    ConfidenceLevel,
    DetectionMethod,
    EntropyClass,
    PackerType,
)
from packerscope.core.interfaces import BaseDetector
from packerscope.core.models import DetectionResult, PackerVerdict
from packerscope.detectors.signature_detector import SignatureDetector
from packerscope.utils.logger import get_logger

if TYPE_CHECKING:
    from packerscope.context import PEContext

logger = get_logger(__name__)


class HeuristicDetector(BaseDetector):
    """Weighted composite heuristic engine for packer detection.

    This detector runs last in the pipeline and aggregates signals from
    all prior detectors into a single confidence score. Each signal
    contributes a configurable weight to the total score.

    The engine also performs packer identification by correlating
    signals across detectors (e.g., UPX section names + UPX signature
    match + high entropy = high-confidence UPX detection).

    Attributes:
        name: "heuristic"
        description: Human-readable description.
        priority: 200 (runs last).
        weights: Configurable weight values for each feature.
    """

    name: str = "heuristic"
    description: str = "Weighted composite heuristic engine aggregating all detection signals"
    version: str = "1.0.0"
    priority: int = 200  # Runs last

    def __init__(self, weights: HeuristicWeights | None = None) -> None:
        """Initialize with optional custom weights.

        Args:
            weights: Custom heuristic weights. If None, defaults from
                ``HeuristicWeights`` are used.
        """
        self._explicit_weights = weights is not None
        self._weights: HeuristicWeights = weights or HeuristicWeights()
        self._max_score = self._weights.max_score
        self._weight_baseline = self._weights.max_score

    def _available_max_score(self, ctx: PEContext) -> float:
        """Normalization denominator restricted to *available* signal channels.

        Static weights include channels that were never able to run for a
        given scan (e.g. ``yara`` when the optional *yara-python* package is
        not installed, or structure-derived features when the PE structure
        detector is disabled).  Dividing by the full static sum dilutes real
        positives and manufactured misses for genuinely packed files
        (audited live against UPX 5.2.1 x64: 72/196 = 0.367 < 0.40).

        A channel only counts toward the denominator when its input source
        is actually present in the analysis context for this scan.
        """
        w = self._weights
        total = 0.0
        if ctx.entropy is not None:
            total += w.high_entropy
        if ctx.sections:
            total += (
                w.suspicious_section_names
                + w.known_packer_sections
                + w.rwx_sections
                + w.compressed_resources
            )
        if ctx.imports is not None:
            total += w.tiny_iat
        if "signatures" in ctx.detection_results:
            total += w.signature_match
        if "yara" in ctx.detection_results:
            total += w.yara_match
        if ctx.entrypoint is not None:
            total += w.entry_point_stub + w.ep_outside_text
        if ctx.structure is not None:
            total += (
                w.large_overlay
                + w.no_relocations
                + w.abnormal_alignment
                + w.missing_debug_info
                + w.suspicious_timestamp
            )
        return total if total > 0 else w.max_score

    def detect(self, ctx: PEContext) -> DetectionResult:
        """Aggregate all prior detection results into a composite score.

        Evaluates each feature signal from prior detectors, applies
        configurable weights, normalizes the score, and produces a
        final packer verdict.

        Args:
            ctx: Analysis context with all prior detection results.

        Returns:
            DetectionResult with composite confidence and packer verdict.
        """
        start = time.monotonic()
        if not self._explicit_weights:
            cfg = getattr(ctx, "config", None)
            cfg_weights = getattr(cfg, "heuristic_weights", None) if cfg is not None else None
            if isinstance(cfg_weights, HeuristicWeights) and self._weights == HeuristicWeights():
                self._weights = cfg_weights
        self._max_score = self._available_max_score(ctx)
        self._weight_baseline = self._weights.max_score

        score = 0.0
        reasons: list[str] = []
        packer_votes: dict[PackerType, float] = {}

        # --- Feature: High Entropy ---
        score, reasons = self._check_entropy(ctx, score, reasons, packer_votes)

        # --- Feature: Suspicious Section Names ---
        score, reasons = self._check_sections(ctx, score, reasons, packer_votes)

        # --- Feature: Tiny IAT ---
        score, reasons = self._check_iat(ctx, score, reasons, packer_votes)

        # --- Feature: RWX Sections ---
        score, reasons = self._check_rwx_sections(ctx, score, reasons, packer_votes)

        # --- Feature: Signature Match ---
        score, reasons = self._check_signatures(ctx, score, reasons, packer_votes)

        # --- Feature: YARA Match ---
        score, reasons = self._check_yara(ctx, score, reasons, packer_votes)

        # --- Feature: Entry Point Stub ---
        score, reasons = self._check_entrypoint(ctx, score, reasons, packer_votes)

        # --- Feature: EP Outside .text ---
        score, reasons = self._check_ep_location(ctx, score, reasons, packer_votes)

        # --- Feature: Large Overlay ---
        score, reasons = self._check_overlay(ctx, score, reasons, packer_votes)

        # --- Feature: No Relocations ---
        score, reasons = self._check_relocations(ctx, score, reasons, packer_votes)

        # --- Feature: Abnormal Alignment ---
        score, reasons = self._check_alignment(ctx, score, reasons, packer_votes)

        # --- Feature: Compressed Resources ---
        score, reasons = self._check_compressed_resources(ctx, score, reasons, packer_votes)

        # --- Feature: Missing Debug Info ---
        score, reasons = self._check_debug_info(ctx, score, reasons, packer_votes)

        # --- Feature: Suspicious Timestamp ---
        score, reasons = self._check_timestamp(ctx, score, reasons, packer_votes)

        # Normalize score to 0.0–1.0
        normalized_score = min(score / self._max_score, 1.0) if self._max_score > 0 else 0.0
        confidence_level = ConfidenceLevel.from_score(normalized_score)

        # Correlated packed verdict: standard threshold is 0.40, but lower to 0.35 if a verified
        # specific packer signal (known packer section, signature, YARA match, or entrypoint stub) is present.
        section_result = ctx.get_detection("sections")
        has_strong_signal = bool(
            (
                section_result
                and section_result.is_packed
                and section_result.packer_hint not in (PackerType.NONE, PackerType.UNKNOWN)
            )
            or ctx.signature_matches
            or ctx.yara_matches
            or (ctx.entrypoint and ctx.entrypoint.stub_detected)
        )
        is_packed = normalized_score >= 0.40 or (normalized_score >= 0.35 and has_strong_signal)

        # Determine packer from votes
        packer = (
            self._determine_packer(packer_votes, is_packed=True) if is_packed else PackerType.NONE
        )

        # Build verdict and store in context
        contributing = {
            name: result.confidence
            for name, result in ctx.detection_results.items()
            if result.is_packed
        }

        verdict = PackerVerdict(
            is_packed=is_packed,
            packer=packer,
            confidence=normalized_score,
            confidence_level=confidence_level,
            reasons=reasons,
            contributing_detectors=contributing,
        )
        ctx.verdict = verdict

        duration = time.monotonic() - start

        logger.info(
            "heuristic_analysis_complete",
            score=round(normalized_score, 4),
            is_packed=is_packed,
            packer=packer.value,
            confidence_level=confidence_level.value,
            num_reasons=len(reasons),
        )

        return DetectionResult(
            detector_name=self.name,
            method=DetectionMethod.HEURISTIC,
            is_packed=is_packed,
            packer_hint=packer,
            confidence=normalized_score,
            reasons=reasons,
            details={
                "raw_score": round(score, 2),
                "max_score": self._max_score,
                "max_score_unavailable": round(self._weight_baseline - self._max_score, 2),
                "normalized_score": round(normalized_score, 4),
                "confidence_level": confidence_level.value,
                "packer_votes": {k.value: round(v, 3) for k, v in packer_votes.items()},
            },
            duration_seconds=duration,
        )

    def _check_entropy(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check entropy signals from the entropy detector."""
        if ctx.entropy is None:
            return score, reasons

        high_file = ctx.entropy.whole_file_class in (EntropyClass.HIGH, EntropyClass.VERY_HIGH)
        if high_file:
            weight = self._weights.high_entropy
            score += weight
            reasons.append(
                f"High whole-file entropy: {ctx.entropy.whole_file_entropy:.2f} "
                f"({ctx.entropy.whole_file_class.value})"
            )

        # Check for non-resource sections with high or very high entropy
        # Packed GUI applications often have medium whole-file entropy (< 6.5) due to large
        # uncompressed resource directories (.rsrc icons/manifests), while their code sections
        # (UPX1, .text, etc.) are heavily compressed (> 7.2).
        non_rsrc_high = [
            se
            for se in ctx.entropy.section_entropies
            if se.entropy_class in (EntropyClass.HIGH, EntropyClass.VERY_HIGH)
            and ".rsrc" not in se.name.lower()
        ]
        non_rsrc_very_high = [
            se
            for se in non_rsrc_high
            if se.entropy_class == EntropyClass.VERY_HIGH or se.entropy >= 7.2
        ]

        if not high_file and non_rsrc_high:
            weight = self._weights.high_entropy
            factor = 1.0 if non_rsrc_very_high else 0.8
            score += weight * factor
            target_secs = non_rsrc_very_high or non_rsrc_high
            names = ", ".join(f"{s.name} ({s.entropy:.2f})" for s in target_secs)
            reasons.append(f"High section entropy in non-resource section(s): {names}")

        # Check for multiple high-entropy sections
        high_sections = [
            se
            for se in ctx.entropy.section_entropies
            if se.entropy_class in (EntropyClass.HIGH, EntropyClass.VERY_HIGH)
        ]
        if len(high_sections) > 1:
            score += 5  # Bonus for multiple high-entropy sections
            reasons.append(f"{len(high_sections)} sections with high entropy")

        return score, reasons

    def _check_sections(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check section name signals."""
        section_result = ctx.get_detection("sections")
        if section_result is None:
            return score, reasons

        if section_result.is_packed and section_result.packer_hint != PackerType.NONE:
            weight = self._weights.known_packer_sections
            score += weight
            packer = section_result.packer_hint
            votes[packer] = votes.get(packer, 0) + weight
            reasons.append(f"Known packer section names detected: {packer.value}")

            # Check if multiple known packer sections were matched (e.g. UPX0 and UPX1)
            details = getattr(section_result, "details", {}) or {}
            scores_map = details.get("packer_scores", {})
            if scores_map.get(packer.value, 0) >= 20:
                score += 5  # Bonus for multiple packer section names
                votes[packer] = votes.get(packer, 0) + 5
        elif section_result.is_packed:
            weight = self._weights.suspicious_section_names
            score += weight
            reasons.append("Suspicious section names detected")

        # Check for blank/null section names
        blank_sections = [
            s for s in ctx.sections if not s.name.strip() or s.name.strip("\x00") == ""
        ]
        if blank_sections:
            score += 5
            reasons.append(f"{len(blank_sections)} sections with blank names")

        return score, reasons

    def _check_iat(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check IAT signals."""
        if ctx.imports is None:
            return score, reasons

        if ctx.imports.total_imports < 10:
            weight = self._weights.tiny_iat
            score += weight
            reasons.append(
                f"Very small IAT: {ctx.imports.total_imports} total imports "
                f"({ctx.imports.dll_count} DLLs, {ctx.imports.api_count} APIs)"
            )

        if ctx.imports.has_dynamic_loading:
            score += 10
            reasons.append("Dynamic loading pattern detected (LoadLibrary + GetProcAddress only)")

        if ctx.imports.suspicious_apis:
            score += min(len(ctx.imports.suspicious_apis) * 2, 10)
            reasons.append(
                f"{len(ctx.imports.suspicious_apis)} suspicious APIs: "
                f"{', '.join(ctx.imports.suspicious_apis[:5])}"
            )

        return score, reasons

    def _check_rwx_sections(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for read-write-execute sections."""
        rwx = [s for s in ctx.sections if s.is_rwx]
        if rwx:
            weight = self._weights.rwx_sections
            score += weight
            reasons.append(
                f"{len(rwx)} section(s) with RWX permissions: {', '.join(s.name for s in rwx)}"
            )
        return score, reasons

    def _check_signatures(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check signature match signals."""
        if ctx.signature_matches:
            weight = self._weights.signature_match
            sorted_matches = sorted(ctx.signature_matches, key=lambda m: m.confidence, reverse=True)
            best = sorted_matches[0]
            score += weight * best.confidence
            reasons.append(
                f"Signature match: {best.signature_name} (confidence: {best.confidence:.0%})"
            )
            sig_result = ctx.get_detection("signatures")
            fallback_packer = (
                sig_result.packer_hint
                if sig_result and sig_result.packer_hint != PackerType.NONE
                else PackerType.NONE
            )
            seen_families: set[PackerType] = set()
            for m in sorted_matches:
                packer = SignatureDetector._name_to_packer(m.signature_name)
                if packer in (PackerType.NONE, PackerType.UNKNOWN) and fallback_packer not in (
                    PackerType.NONE,
                    PackerType.UNKNOWN,
                ):
                    packer = fallback_packer
                if packer != PackerType.NONE:
                    factor = 1.0 if packer not in seen_families else 0.5
                    seen_families.add(packer)
                    votes[packer] = votes.get(packer, 0.0) + factor * weight * m.confidence
        return score, reasons

    def _check_yara(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check YARA match signals."""
        if ctx.yara_matches:
            weight = self._weights.yara_match
            best = max(ctx.yara_matches, key=lambda m: m.confidence)
            score += weight * best.confidence
            reasons.append(f"YARA rule match: {best.rule_name} (confidence: {best.confidence:.0%})")
            yara_result = ctx.get_detection("yara")
            if yara_result and yara_result.packer_hint != PackerType.NONE:
                packer = yara_result.packer_hint
                votes[packer] = votes.get(packer, 0) + weight * best.confidence
        return score, reasons

    def _check_entrypoint(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check entry point stub signals."""
        if ctx.entrypoint is None:
            return score, reasons

        if ctx.entrypoint.stub_detected:
            weight = self._weights.entry_point_stub
            score += weight
            stub_info = f" ({ctx.entrypoint.stub_type})" if ctx.entrypoint.stub_type else ""
            reasons.append(f"Packer stub detected at entry point{stub_info}")

        if ctx.entrypoint.jump_chain_detected:
            score += 5
            reasons.append("Jump chain detected at entry point")

        if ctx.entrypoint.nop_sled_detected:
            score += 3
            reasons.append("NOP sled detected at entry point")

        return score, reasons

    def _check_ep_location(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check if entry point is outside the .text section."""
        if ctx.entrypoint is None:
            return score, reasons

        if not ctx.entrypoint.is_in_code_section:
            weight = self._weights.ep_outside_text
            score += weight
            reasons.append(f"Entry point in non-code section: {ctx.entrypoint.entry_point_section}")
        return score, reasons

    def _check_overlay(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for large overlay data.

        Only flags overlays > 100 KB AND when other packer signals are already
        present.  GCC/MinGW appends 30-80 KB of exception/debug data as overlay
        in normal release builds, so a low threshold causes false positives.
        """
        if ctx.structure is None:
            return score, reasons

        if ctx.structure.has_overlay and ctx.structure.overlay_size > 100 * 1024 and score > 5:
            weight = self._weights.large_overlay
            score += weight
            size_kb = ctx.structure.overlay_size / 1024
            reasons.append(f"Large overlay data: {size_kb:.1f} KB")
        return score, reasons

    def _check_relocations(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for missing relocations."""
        if ctx.structure is None:
            return score, reasons

        # Missing relocations in a DLL is especially suspicious
        if not ctx.structure.has_relocations and ctx.structure.is_dll:
            weight = self._weights.no_relocations
            score += weight * 2  # Double weight for DLLs
            reasons.append("DLL missing relocations (highly suspicious)")
        elif not ctx.structure.has_relocations:
            weight = self._weights.no_relocations
            score += weight
            reasons.append("Missing relocation table")
        return score, reasons

    def _check_alignment(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for abnormal section/file alignment."""
        if ctx.structure is None:
            return score, reasons

        # Check section alignment is power of 2
        sa = ctx.structure.section_alignment
        if sa > 0 and (sa & (sa - 1)) != 0:
            weight = self._weights.abnormal_alignment
            score += weight
            reasons.append(f"Abnormal section alignment: {sa:#x}")

        fa = ctx.structure.file_alignment
        if fa > 0 and (fa & (fa - 1)) != 0:
            score += 3
            reasons.append(f"Abnormal file alignment: {fa:#x}")

        return score, reasons

    def _check_compressed_resources(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for compressed or encrypted resources (.rsrc section)."""
        for sec in ctx.sections:
            if (
                ".rsrc" in sec.name.strip().rstrip("\x00").lower()
                and (sec.entropy_class == EntropyClass.VERY_HIGH or sec.entropy >= 7.2)
                and sec.raw_size > 1024
            ):
                weight = self._weights.compressed_resources
                score += weight
                reasons.append("Compressed resources detected (very high .rsrc entropy)")
                break
        return score, reasons

    def _check_debug_info(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for missing debug information.

        Only penalizes when ≥2 other positive signals are already present,
        because most production release builds strip debug info legitimately.
        """
        if ctx.structure is None:
            return score, reasons

        if not ctx.structure.has_debug_info and score > 10:
            weight = self._weights.missing_debug_info
            score += weight
            reasons.append("No debug information present")
        return score, reasons

    def _check_timestamp(
        self,
        ctx: PEContext,
        score: float,
        reasons: list[str],
        votes: dict[PackerType, float],
    ) -> tuple[float, list[str]]:
        """Check for suspicious compile timestamp.

        Only penalizes when the timestamp anomaly is correlated with a small
        import count (<15), because reproducible builds and stripped tools
        legitimately use timestamp=0 without being packed.
        """
        if ctx.structure is None:
            return score, reasons

        if not ctx.structure.compile_timestamp_valid:
            # Correlated guard: timestamp alone is not sufficient signal
            small_imports = ctx.imports is not None and ctx.imports.total_imports < 15
            if small_imports:
                weight = self._weights.suspicious_timestamp
                score += weight
                ts = ctx.structure.compile_timestamp
                reasons.append(f"Suspicious compile timestamp with minimal imports: {ts}")
        return score, reasons

    def _determine_packer(
        self, votes: dict[PackerType, float], is_packed: bool = False
    ) -> PackerType:
        """Select the packer with the highest weighted vote.

        Args:
            votes: Packer type to cumulative vote weight mapping.
            is_packed: Whether the overall verdict is packed.

        Returns:
            The PackerType with the highest total votes, or
            GENERIC_PACKED if votes exist but no clear winner,
            UNKNOWN if packed with no votes, or NONE if not packed with no votes.
        """
        if not votes:
            return PackerType.UNKNOWN if is_packed else PackerType.NONE

        # Filter out NONE and UNKNOWN
        valid_votes = {
            k: v for k, v in votes.items() if k not in (PackerType.NONE, PackerType.UNKNOWN)
        }

        if not valid_votes:
            return PackerType.GENERIC_PACKED

        best = max(valid_votes, key=valid_votes.get)  # type: ignore[arg-type]

        # Require a minimum vote threshold
        if valid_votes[best] < 10:
            return PackerType.GENERIC_PACKED

        return best
