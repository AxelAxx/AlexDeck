# Chain profile

The profile stores the level and dynamics of the raw takes the chain was tuned with. It lives in `personal/chain_profile.json` and is not pushed to a public repo.

## Create it (once)
1. Gather the **unprocessed** takes the chain was tuned with, one per role: `lead`, `doublers`, `adlibs`.
2. Copy `personal-example/` to `personal/`.
3. For each role, run:
```
python scripts/voice_profile.py build personal/chain_profile.json --role lead --mic "MIC" take.wav
```

With fewer than 8 phrases, that role is only good for level: its dynamics are not reliable.

**Your own areas (optional).** Before measuring, add `bands_hz` to the profile with the areas where your chain's processors act: `"bands_hz": {"name": [from, to]}`. If you change them, every role has to be measured again.

## What each measurement controls
| Measurement | What it controls |
|---|---|
| `phrase_median_lufs` | The gain. It is the main value |
| `phrase_spread_db` | Difference between phrases: leveller |
| `inside_phrase_range_db` | Movement inside each phrase: compressor |
| `sample_peak_dbfs`, `crest_db` | Peaks the saturation receives |
| `bands_dbfs` | Level by area. Informative only |

The margin is 2 dB, because a single take already varies by about that much between its own parts.

Convention: everything is measured as stereo, duplicating mono. Mono measured as is would read 3 LU lower.

## When to renew it
Only if the chain is recalibrated (for example, for a new room), with `--replace`. Neither a song nor a new mic changes the profile.
