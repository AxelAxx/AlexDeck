"""Pure analysis of a vocal take. No file access and no mixing decisions."""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from scipy.signal import butter, lfilter, sosfiltfilt

FLOOR_DB = -120.0
FRAME_S = 0.05
# BS.1770-4 momentary block and overlap.
BLOCK_S = 0.4
BLOCK_HOP_S = 0.1
# A pause shorter than this is articulation or a breath, not a new phrase.
MIN_GAP_S = 0.2
# Shorter islands are clicks or loose syllables and would skew phrase statistics.
MIN_PHRASE_S = 0.4
# Relative to the loud frames, so it follows the take instead of its recording gain.
# 20 dB keeps breaths out: at 30 dB they glued a long run of a real take into one phrase.
PHRASE_GATE_DB = 20.0
# Dense singing has no pauses, so longer runs are cut at their quietest point.
MAX_PHRASE_S = 4.0
# Noise is searched well below the voice, regardless of the phrase gate.
NOISE_GATE_DB = 30.0

Bands = dict[str, tuple[float, float]]
# Generic regions. A profile can replace them with the ones its own chain listens to.
DEFAULT_BANDS_HZ: Bands = {
    "rumble": (20.0, 80.0),
    "low": (80.0, 180.0),
    "body": (180.0, 400.0),
    "low_mid": (400.0, 1000.0),
    "mid": (1000.0, 2500.0),
    "presence": (2500.0, 5000.0),
    "sibilance": (5000.0, 10000.0),
}


class AnalysisError(ValueError):
    """The audio cannot be measured reliably."""


@dataclass(frozen=True)
class Phrase:
    start_s: float
    end_s: float
    loudness: float
    range_db: float


@dataclass(frozen=True)
class VoiceMetrics:
    duration_s: float
    integrated_lufs: float
    phrase_median_lufs: float
    phrase_spread_db: float
    inside_phrase_range_db: float
    sample_peak_dbfs: float
    crest_db: float
    noise_floor_dbfs: float | None
    bands_dbfs: dict[str, float]
    phrases: tuple[Phrase, ...]


def to_db(power: np.ndarray | float) -> np.ndarray | float:
    return 10.0 * np.log10(np.maximum(power, 10 ** (FLOOR_DB / 10)))


def as_stereo(audio: np.ndarray) -> np.ndarray:
    """Mono reads 3 LU lower than the same voice on two channels, so use one convention."""
    if audio.ndim == 1:
        audio = audio[:, None]
    if audio.shape[1] == 1:
        return np.repeat(audio, 2, axis=1)
    if audio.shape[1] == 2:
        return audio
    raise AnalysisError(f"Expected mono or stereo, got {audio.shape[1]} channels")


def k_weight(audio: np.ndarray, rate: int) -> np.ndarray:
    """BS.1770 K-weighting derived from its analog prototype, valid at any sample rate."""
    k = np.tan(np.pi * 1681.974450955533 / rate)
    q, vh = 0.7071752369554196, 10 ** (3.999843853973347 / 20)
    vb = vh**0.4996667741545416
    a0 = 1 + k / q + k * k
    shelf_b = np.array([vh + vb * k / q + k * k, 2 * (k * k - vh), vh - vb * k / q + k * k]) / a0
    shelf_a = np.array([1.0, 2 * (k * k - 1) / a0, (1 - k / q + k * k) / a0])

    k = np.tan(np.pi * 38.13547087602444 / rate)
    q = 0.5003270373238773
    a0 = 1 + k / q + k * k
    high_a = np.array([1.0, 2 * (k * k - 1) / a0, (1 - k / q + k * k) / a0])
    shelved = lfilter(shelf_b, shelf_a, audio, axis=0)
    return lfilter([1.0, -2.0, 1.0], high_a, shelved, axis=0)


def _frame_power(audio: np.ndarray, size: int, hop: int) -> np.ndarray:
    """Channel-summed mean power per frame."""
    energy = np.concatenate(([0.0], np.cumsum(np.sum(audio**2, axis=1))))
    starts = np.arange(0, len(audio) - size + 1, hop)
    return (energy[starts + size] - energy[starts]) / size


def integrated_loudness(weighted: np.ndarray, rate: int) -> float:
    power = _frame_power(weighted, int(BLOCK_S * rate), int(BLOCK_HOP_S * rate))
    if power.size == 0:
        raise AnalysisError("Take is shorter than 400 ms")
    loudness = -0.691 + to_db(power)
    audible = power[loudness > -70.0]
    if audible.size == 0:
        raise AnalysisError("Take is silent")
    gate = -0.691 + to_db(audible.mean()) - 10.0
    return float(-0.691 + to_db(power[(loudness > -70.0) & (loudness > gate)].mean()))


def _find_phrases(frame_db: np.ndarray) -> list[tuple[int, int]]:
    active = frame_db > np.percentile(frame_db[frame_db > -80.0], 95) - PHRASE_GATE_DB
    edges = np.flatnonzero(np.diff(np.concatenate(([0], active.astype(int), [0]))))
    merged: list[tuple[int, int]] = []
    for start, end in zip(edges[::2], edges[1::2]):
        if merged and (start - merged[-1][1]) * FRAME_S < MIN_GAP_S:
            merged[-1] = (merged[-1][0], int(end))
        else:
            merged.append((int(start), int(end)))
    pieces = [piece for span in merged for piece in _split_long(frame_db, *span)]
    return [(s, e) for s, e in pieces if (e - s) * FRAME_S >= MIN_PHRASE_S]


def _split_long(frame_db: np.ndarray, start: int, end: int) -> list[tuple[int, int]]:
    pending, pieces = [(start, end)], []
    margin = round(MAX_PHRASE_S / 4 / FRAME_S)
    while pending:
        left, right = pending.pop()
        if (right - left) * FRAME_S <= MAX_PHRASE_S:
            pieces.append((left, right))
            continue
        # The margin avoids shaving off slivers at the edges of the run.
        cut = left + margin + int(np.argmin(frame_db[left + margin : right - margin]))
        pending += [(left, cut), (cut, right)]
    return sorted(pieces)


def _band_levels(mono: np.ndarray, rate: int, active: np.ndarray, frame: int, bands: Bands) -> dict[str, float]:
    levels = {}
    for name, (low, high) in bands.items():
        sos = butter(4, [low, high], btype="bandpass", fs=rate, output="sos")
        power = _frame_power(sosfiltfilt(sos, mono)[:, None], frame, frame)[: len(active)]
        # P95: thresholds react to the loud moments, not to the average.
        levels[name] = round(float(np.percentile(to_db(power[active[: len(power)]]), 95)), 2)
    return levels


def analyse(audio: np.ndarray, rate: int, bands: Bands = DEFAULT_BANDS_HZ) -> VoiceMetrics:
    if rate < 32000:
        raise AnalysisError(f"Sample rate {rate} Hz is too low to measure sibilance")
    if not np.all(np.isfinite(audio)):
        raise AnalysisError("Audio contains NaN or infinite samples")
    audio = as_stereo(np.asarray(audio, dtype=np.float64))
    weighted = k_weight(audio, rate)
    integrated = integrated_loudness(weighted, rate)

    frame = int(FRAME_S * rate)
    frame_db = -0.691 + to_db(_frame_power(weighted, frame, frame))
    spans = _find_phrases(frame_db)
    if not spans:
        raise AnalysisError("No sung phrases found")

    phrases = []
    active = np.zeros(len(frame_db), dtype=bool)
    for start, end in spans:
        inside = frame_db[start:end]
        # Drop consonant gaps and tails: only sung material describes the performance level.
        sung = inside > inside.max() - 20.0
        active[start:end] = sung
        low, high = np.percentile(inside[sung], [10, 95])
        loudness = float(to_db(np.mean(10 ** (inside[sung] / 10))))
        phrases.append(Phrase(start * FRAME_S, end * FRAME_S, loudness, float(high - low)))

    levels = np.array([p.loudness for p in phrases])
    mono = audio.mean(axis=1)
    peak = float(np.max(np.abs(audio)))
    plain_db = to_db(_frame_power(mono[:, None], frame, frame))
    # Digital silence between edited clips says nothing about the room.
    quiet = plain_db[(frame_db < levels.min() - NOISE_GATE_DB) & (plain_db > -110.0)]
    return VoiceMetrics(
        duration_s=len(audio) / rate,
        integrated_lufs=integrated,
        phrase_median_lufs=float(np.median(levels)),
        phrase_spread_db=float(np.percentile(levels, 90) - np.percentile(levels, 10)),
        inside_phrase_range_db=float(np.median([p.range_db for p in phrases])),
        sample_peak_dbfs=float(20 * np.log10(peak)),
        crest_db=float(20 * np.log10(peak) - to_db(np.mean(10 ** (plain_db[active] / 10)))),
        noise_floor_dbfs=float(np.median(quiet)) if quiet.size >= 10 else None,
        bands_dbfs=_band_levels(mono, rate, active, frame, bands),
        phrases=tuple(phrases),
    )
