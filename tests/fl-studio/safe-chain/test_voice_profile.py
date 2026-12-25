"""Synthetic-signal tests: known levels in, known numbers out."""
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest
import soundfile as sf

SCRIPTS = Path(__file__).parents[3] / "decks" / "fl-studio" / "safe-chain" / "scripts"
sys.path.insert(0, str(SCRIPTS))
import voice_metrics as vm  # noqa: E402
import voice_profile as vp  # noqa: E402

RATE = 48000


def sung(levels_db, wobble_db=0.0, seconds=2.0, gap=0.8):
    """Harmonic 196 Hz tone per phrase, separated by a -85 dBFS noise floor."""
    rng = np.random.default_rng(1)
    t = np.arange(int(seconds * RATE)) / RATE
    tone = sum(np.sin(2 * np.pi * 196 * n * t) / n for n in range(1, 40))
    tone *= 10 ** (wobble_db / 2 * np.sin(2 * np.pi * 1.5 * t) / 20) / np.max(np.abs(tone))
    silence = np.zeros(int(gap * RATE))
    parts = [silence]
    for level in levels_db:
        parts += [tone * 10 ** (level / 20), silence]
    audio = np.concatenate(parts)
    return audio + rng.normal(0, 10 ** (-85 / 20), len(audio))


def empty_profile():
    return {"roles": dict.fromkeys(vp.ROLES)}


def profile_from(audio):
    return vp.store_role(empty_profile(), "principal", vm.analyse(audio, RATE), "ref.wav", "test")


@pytest.mark.parametrize("rate", [44100, 48000, 96000])
def test_loudness_matches_bs1770_calibration_tone(rate):
    t = np.arange(rate * 5) / rate
    tone = np.sin(2 * np.pi * 997 * t)
    # BS.1770: a 0 dBFS 997 Hz sine on ONE channel reads -3.01 LKFS, so on two it reads 0.
    assert vm.analyse(tone, rate).integrated_lufs == pytest.approx(0.0, abs=0.05)


def test_mono_and_dual_mono_read_the_same():
    mono = sung([-12, -12])
    assert vm.analyse(mono, RATE) == vm.analyse(np.column_stack([mono, mono]), RATE)


def test_phrases_and_spread_are_recovered():
    metrics = vm.analyse(sung([-10, -14, -18, -22, -26]), RATE)
    assert len(metrics.phrases) == 5
    assert metrics.phrase_spread_db == pytest.approx(12.8, abs=0.3)  # P90-P10 of 16 dB, 5 points


def test_gain_is_recovered_and_no_dynamics_are_suggested():
    result = vp.compare(profile_from(sung([-12] * 8)), "principal", vm.analyse(sung([-18] * 8), RATE))
    assert result["trim_gain_db"] == pytest.approx(6.0, abs=0.1)
    assert not result["try_rider"] and not result["compressor_candidate"]
    assert all(abs(d) < 0.5 for b, d in result["band_difference_after_gain_db"].items() if b not in ("rumble", "low"))


def test_uneven_phrases_ask_for_the_rider_not_the_compressor():
    take = vm.analyse(sung([-8, -20, -10, -22] * 2), RATE)
    result = vp.compare(profile_from(sung([-12] * 8)), "principal", take)
    assert result["try_rider"] and not result["compressor_candidate"]


def test_moving_words_make_a_compressor_candidate():
    take = vm.analyse(sung([-12] * 8, wobble_db=12), RATE)
    result = vp.compare(profile_from(sung([-12] * 8, wobble_db=4)), "principal", take)
    assert result["compressor_candidate"] and not result["try_rider"]


def test_dense_take_is_never_compressed():
    take = vm.analyse(sung([-12] * 8), RATE)
    result = vp.compare(profile_from(sung([-12] * 8, wobble_db=12)), "principal", take)
    assert not result["compressor_candidate"]
    assert any("do not compress" in note for note in result["notes"])


def test_few_phrases_only_give_a_gain():
    take = vm.analyse(sung([-8, -24, -8]), RATE)
    result = vp.compare(profile_from(sung([-12] * 8)), "principal", take)
    assert not result["dynamics_reliable"] and not result["try_rider"]


def test_long_runs_without_pauses_are_split():
    metrics = vm.analyse(sung([-12], wobble_db=6, seconds=15), RATE)
    assert len(metrics.phrases) >= 4
    assert max(p.end_s - p.start_s for p in metrics.phrases) <= vm.MAX_PHRASE_S + 0.01


@pytest.mark.parametrize("audio", [np.zeros(RATE * 2), np.full(RATE * 2, np.nan)])
def test_unusable_audio_fails_loudly(audio):
    with pytest.raises(vm.AnalysisError):
        vm.analyse(audio, RATE)


def test_cli_refuses_pending_profile_then_builds_it(tmp_path):
    audio, profile = tmp_path / "ref.wav", tmp_path / "p.json"
    sf.write(audio, sung([-12] * 3), RATE, subtype="FLOAT")
    profile.write_text(json.dumps(empty_profile()))

    def cli(*args):
        return subprocess.run([sys.executable, str(SCRIPTS / "voice_profile.py"), *map(str, args)],
                              capture_output=True, text=True)

    pending = cli("compare", profile, audio, "--role", "principal")
    assert pending.returncode == 1 and "pending" in pending.stderr
    assert cli("build", profile, audio, "--role", "principal", "--mic", "x").returncode == 0
    assert cli("build", profile, audio, "--role", "principal", "--mic", "x").returncode == 1
    same = cli("compare", profile, audio, "--role", "principal")
    assert json.loads(same.stdout)["trim_gain_db"] == 0.0


def test_section_isolates_a_whispered_part(tmp_path):
    path = tmp_path / "take.wav"
    # Two loud phrases end at 5.6 s; two quiet ones follow.
    sf.write(path, sung([-10, -10, -30, -30]), RATE, subtype="FLOAT")
    loud, quiet = vp.measure(path, 0, 6.0), vp.measure(path, 6.0)
    assert loud.phrase_median_lufs - quiet.phrase_median_lufs == pytest.approx(20, abs=0.1)
    with pytest.raises(vm.AnalysisError):
        vp.measure(path, 5, 500)


def test_profile_bands_reach_the_measurement(tmp_path):
    path = tmp_path / "take.wav"
    sf.write(path, sung([-12] * 3), RATE, subtype="FLOAT")
    bands = vp.profile_bands({"bands_hz": {"mine": [300, 600]}})
    assert set(vp.measure(path, bands=bands).bands_dbfs) == {"mine"}
    with pytest.raises(vp.ProfileError):
        vp.profile_bands({"bands_hz": {"broken": [600, 300]}})
