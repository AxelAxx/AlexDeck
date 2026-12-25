# PRE channel in FL Studio

Status: design. **Not tried in a real session yet.**

## Routing
```
Voice clip → [PRE Main] → lead vocal track → vocal chain → vocal bus → Master
```
`PRE Main` goes out **only** to the lead vocal track ("Route selected to this track only"). PRE fader at 0 dB and send at 100%: the fader comes after the effects, so moving it changes what the chain receives.

One PRE channel per singer and per role (Main, Doublers, Adlibs), because each has its own gain. Start with `PRE Main` only.

## Slots
Actual plugins and tracks: `personal/channel.md`. Any brand that does the same job works.

| # | Function | Initial state | What for |
|---|---|---|---|
| 1 | Tuning | Bypassed if the tuning is already printed | Tuning goes before any dynamics |
| 2 | EQ with filter, "PRE Clean" | Everything at 0; HPF only if rumble remains | Rumble, capture faults and level (Output) |
| 3 | Automatic leveller, "PRE Rider" | **Bypassed** | Even out phrases without a compressor |
| 4 | Compressor, "PRE Comp" | **Bypassed** | Last resort, for words that jump out |
| 5 | Recorder, "PRE Tap" | Active | WAV (32-bit float) of what enters the chain, in a connected folder |

- Tuning cannot act twice: if it is on PRE, bypass it on the vocal track.
- The level is set at the EQ's Output, **before** the Rider and the compressor, so their thresholds mean the same on every take.
- If the compressor or the Rider changes the average level, compensate at its own output.
- If the chain already has a leveller and a compressor, the PRE ones do not replace them.

## Setup (once, by hand)
FL's API cannot load plugins. The person mounts the 5 slots in a copy of their template, saves the mixer track state, and from there Claude only moves knobs.

## What cannot run live
| Task | Where |
|---|---|
| Isolated mouth clicks | Audio repair tool on a copy of the clip, only on the affected syllable |
| Isolated pops | Dynamic HPF or a cut at that exact moment, not a higher HPF for the whole take |
| 1 or 2 phrases out of place | Clip gain |
