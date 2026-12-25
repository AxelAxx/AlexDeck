---
name: safe-chain
description: Prepares a vocal take for the vocal chain from an editable pre-chain channel in FL Studio, with the level and dynamics the preset expects and without changing the timbre. Use when the person brings a new take, asks for the pre-chain or to clean rumble, clicks, room build-up or proximity, or when the chain reacts badly to the input level, in any language.
---

# Safe chain: vocal pre-chain

Answer in the language the person writes in, directly. Always separate what is measured from what is a hypothesis.

**Goal:** the voice reaches the chain with the level and dynamics the preset was tuned with. It is not about making it prettier or moving it towards anyone's timbre.

It is a **safety layer**: the chain already fixes most problems. Everything starts bypassed, and only what that take needs is switched on. If it needs nothing, leave it alone and say so. The preamp gain is for recording at a healthy level and with its colour; the fine adjustment to the profile happens here.

## Rules that are never broken
1. The profile (`personal/chain_profile.json`) is for **level and dynamics**. It comes from raw takes, sometimes with room problems: it is never a tonal target.
2. Someone else's example voice is only a guide. Do not match its spectrum. Do not copy settings or results from earlier songs either: each take is analysed on its own.
3. Do not touch the low end, the colour or the way of singing. **Never boost highs here.**
4. What the person says is on purpose (close, whisper, shout) is respected, not corrected.
5. Nothing is printed on the voice, except click repair on a copy of the clip.
6. Work on a copy of the project. At most 3 changes per round.

## Before you start
- If `personal/` exists, read it first: it holds the profile, what the chain does and which plugins the PRE channel uses. If it does not exist, copy `personal-example/` to `personal/` and fill it in with the person. Do not make up what is missing.
- If the profile already has the role measured, **do not ask for the references or measure them again**. If a new role is not in it, ask the person; do not invent values.
- Read the song's `BRIEF.md`. If it does not exist, create it with the `song-brief` skill before measuring. It tells you what is intentional and which sections change intensity.
- To connect to FL and read or move knobs, follow the `fl-mixer` skill.

## Flow
```
- [ ] 1. PRE channel mounted and bypassed (reference/pre-channel.md)
- [ ] 2. Capture the untreated take
- [ ] 3. Measure and compare with the profile
- [ ] 4. Report what you found and clean only proven capture faults (reference/diagnosis.md)
- [ ] 5. Set the level
- [ ] 6. Dynamics, only if the report asks for it
- [ ] 7. Capture the output of the PRE channel and compare again
- [ ] 8. A/B by ear at equal volume
```

**Step 2.** With the recorder in slot 5 of the PRE channel and the rest of that channel bypassed. If it is not mounted, ask for an export of the voice without plugins. Work on 30 s or more with varied phrases.

**Step 3.** From this skill's folder, run (do not rewrite the analysis):
```
pip install -r scripts/requirements.txt
python scripts/voice_profile.py compare personal/chain_profile.json --role lead take.wav
```
Roles: `lead`, `doublers`, `adlibs`. The script gives the gain and whether there is excess dynamics. **It does not decide the EQ.**

If the brief marks whispered or shouted sections, measure each one apart with `--start` and `--end` (seconds). Each section gets its own gain, and the wanted difference is restored after the chain with the fader.

**Step 4.** Report first, correct later. Say what there is (rumble, clicks, build-up, proximity), how much, and whether you would touch it, even if the answer is "nothing".

| Finding | What to do |
|---|---|
| Rumble below the lowest note | Filter it, and say so |
| Clicks | Report the exact second. They are removed with an audio repair tool on a copy of the clip, before the PRE channel |
| Room build-up or unwanted proximity, in excess of the reference | Propose the cut (3 dB at most) and **wait for the person's yes** |
| Build-up equal to or lower than the reference | Do not touch it: the chain already cuts it |
| Sibilance, lack of brightness, colour | Do not touch it: that is the chain's job |

**Step 5.** Apply `trim_gain_db` at the output of the PRE channel's EQ. If the EQ in step 4 changed anything, measure again first.

**Step 6.** In this order, stopping as soon as it fits the profile:

| Report | What to do |
|---|---|
| `dynamics_reliable: false` | Gain only: there are fewer than 8 phrases and the dynamics cannot be judged |
| No warnings | Nothing. Rider and compressor bypassed. This is the normal result to aim for |
| `try_rider` | Even out phrases: clip gain for 1 or 2, automatic leveller for many |
| `compressor_candidate` after levelling | Gentle compressor: ratio 1.5 to 2, 1 to 3 dB of reduction on loud words (starting hypothesis) |
| The take is already denser than the profile | Do not compress. Tell the person |

**Step 7.** Continue only if `trim_gain_db` lands between −1 and +1 dB and there are no new warnings. Otherwise, go back to the step that fails. After 3 rounds, stop: it is probably the take.

## When to say no
If a capture fault needs a cut of more than 3 dB, or the room is audible in the tails, say that moving the mic or recording again is the better investment.

## Deliver
What was measured, what was changed (plugin, knob, before → after), what was left alone and why, and what the person has to decide by ear.

## References
- [pre-channel.md](reference/pre-channel.md): building the channel in FL.
- `personal/chain.md`: which processors in the chain depend on the level (template in `personal-example/`).
- [diagnosis.md](reference/diagnosis.md): how to tell capture from voice.
- [profile.md](reference/profile.md): how the profile is created and renewed.
