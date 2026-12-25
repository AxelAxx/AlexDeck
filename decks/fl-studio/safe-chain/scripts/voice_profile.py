"""Measure takes, build the chain-input profile and compare a new take against it.

  python voice_profile.py measure take.wav
  python voice_profile.py build personal/perfil_cadena.json --role principal --mic "MIC" ref.wav
  python voice_profile.py compare personal/perfil_cadena.json --role principal take.wav
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

import soundfile as sf

from voice_metrics import DEFAULT_BANDS_HZ, AnalysisError, Bands, VoiceMetrics, analyse

ROLES = ("principal", "doublers", "adlibs")
# A real reference take moves about this much between its own thirds, so less is not a fault.
TOLERANCE_DB = 2.0
# With fewer phrases the spread describes chance, not the performance.
MIN_PHRASES_FOR_DYNAMICS = 8
LEVEL_DISAGREEMENT_DB = 1.5


class ProfileError(ValueError):
    """The stored profile cannot be used."""


def measure(path: Path, start_s: float = 0.0, end_s: float | None = None,
            bands: Bands = DEFAULT_BANDS_HZ) -> VoiceMetrics:
    """Measure a take, or one section of it when the performance changes on purpose."""
    info = sf.info(path)
    end_s = info.duration if end_s is None else end_s
    if not 0 <= start_s < end_s <= info.duration:
        raise AnalysisError(f"Section {start_s}-{end_s} s is outside the {info.duration:.1f} s take")
    audio, rate = sf.read(path, dtype="float64", always_2d=True,
                          start=int(start_s * info.samplerate), stop=int(end_s * info.samplerate))
    return analyse(audio, rate, bands)


def load_profile(path: Path) -> dict:
    profile = json.loads(path.read_text(encoding="utf-8"))
    if set(profile.get("roles", {})) != set(ROLES):
        raise ProfileError(f"{path} must define the roles {', '.join(ROLES)}")
    return profile


def profile_bands(profile: dict) -> Bands:
    """Bands of this chain. A profile already measured must keep the bands it was measured with."""
    bands = profile.get("bands_hz", DEFAULT_BANDS_HZ)
    if not all(0 < low < high for low, high in bands.values()):
        raise ProfileError("bands_hz must map each name to [low, high] in Hz")
    return bands


def store_role(profile: dict, role: str, metrics: VoiceMetrics, source: str, mic: str) -> dict:
    summary = {k: v for k, v in asdict(metrics).items() if k != "phrases"}
    summary["phrase_count"] = len(metrics.phrases)
    return {
        **profile,
        "roles": {**profile["roles"], role: {"source": source, "mic": mic, "metrics": summary}},
    }


def compare(profile: dict, role: str, take: VoiceMetrics) -> dict:
    entry = profile["roles"][role]
    if entry is None:
        raise ProfileError(f"Role '{role}' is pending: build it from the reference take first")
    ref = entry["metrics"]

    gain = ref["phrase_median_lufs"] - take.phrase_median_lufs
    spread_excess = take.phrase_spread_db - ref["phrase_spread_db"]
    range_excess = take.inside_phrase_range_db - ref["inside_phrase_range_db"]

    reliable = min(ref["phrase_count"], len(take.phrases)) >= MIN_PHRASES_FOR_DYNAMICS

    notes = []
    if not reliable:
        notes.append("Too few phrases to judge dynamics: use the gain only and decide by ear")
    if abs(gain - (ref["integrated_lufs"] - take.integrated_lufs)) > LEVEL_DISAGREEMENT_DB:
        notes.append("Phrase level and LUFS disagree: check for outlier phrases before trusting the gain")
    if reliable and range_excess < -TOLERANCE_DB:
        notes.append("Take is already denser than the profile: do not compress it")
    return {
        "role": role,
        "trim_gain_db": round(gain, 1),
        "dynamics_reliable": reliable,
        "phrase_spread_excess_db": round(spread_excess, 1),
        "inside_phrase_range_excess_db": round(range_excess, 1),
        # Phrase differences are a level problem, so the rider goes before any compressor.
        "try_rider": reliable and spread_excess > TOLERANCE_DB,
        "compressor_candidate": reliable and range_excess > TOLERANCE_DB,
        # Evidence only: vocal effort and notes also move these numbers.
        "band_difference_after_gain_db": {
            band: round(level + gain - ref["bands_dbfs"][band], 1)
            for band, level in take.bands_dbfs.items()
        },
        "notes": notes,
    }


def _add_section(command: argparse.ArgumentParser) -> None:
    command.add_argument("--start", type=float, default=0.0, help="Section start in seconds")
    command.add_argument("--end", type=float, help="Section end in seconds (default: end of file)")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    measure_command = commands.add_parser("measure")
    measure_command.add_argument("audio", type=Path)
    _add_section(measure_command)
    for name in ("build", "compare"):
        command = commands.add_parser(name)
        command.add_argument("profile", type=Path)
        command.add_argument("audio", type=Path)
        command.add_argument("--role", choices=ROLES, required=True)
        _add_section(command)
        if name == "build":
            command.add_argument("--mic", required=True, help="Microphone used in the reference take")
            command.add_argument("--replace", action="store_true", help="Overwrite a role already measured")
    return parser


def run(args: argparse.Namespace) -> dict:
    if args.command == "measure":
        return asdict(measure(args.audio, args.start, args.end))
    profile = load_profile(args.profile)
    metrics = measure(args.audio, args.start, args.end, profile_bands(profile))
    if args.command == "compare":
        return compare(profile, args.role, metrics)
    if profile["roles"][args.role] is not None and not args.replace:
        raise ProfileError(f"Role '{args.role}' already exists; pass --replace to overwrite it")
    updated = store_role(profile, args.role, metrics, args.audio.name, args.mic)
    args.profile.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return updated["roles"][args.role]


def main() -> int:
    args = _parser().parse_args()
    try:
        print(json.dumps(run(args), indent=2, ensure_ascii=False))
    except (AnalysisError, ProfileError, OSError, sf.LibsndfileError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
