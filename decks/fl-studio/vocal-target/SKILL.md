---
name: vocal-target
description: Turns what the person describes ("a more spacious delay", "more distortion", "silkier", "like the voice in that song") into concrete changes to the vocal chain, sends and effects in FL Studio. Use when they ask for a character, an ambience, an effect or to get closer to a reference voice, with the voice already prepared by the pre-chain, in any language.
---

# Vocal target: the sound of the voice

Answer in the language the person writes in, directly. The person's ear outranks the measurement.

## Rules
1. Pre-chain first: if the input level is not inside the profile, solve it with `safe-chain` before anything else.
2. Use the controls of the person's template first. Anything outside it goes on a copy and is marked as **optional**.
3. Spaces go on sends, filtered and 100% wet. The dry voice stays in front.
4. The lyrics have to be understood.
5. Density comes from parallel, a leveller and saturation, not from raising ratios.
6. At most 3 changes per round, and A/B at equal volume.

## Before you start
If `personal/` exists, read it first: it holds the vocabulary with the knobs of their chain, and their rules. If it does not exist, copy `personal-example/` to `personal/` and fill it in with the person. Do not make up what is missing.

## Flow
```
- [ ] 0. Read BRIEF.md (if missing, song-brief skill)
- [ ] 1. Restate the request in one sentence and pick the row in personal/vocabulary.md, or in reference/vocabulary.md if it is not there
- [ ] 2. Read the current state with fl-mixer
- [ ] 3. Capture 15 to 30 s
- [ ] 4. Propose and apply up to 3 changes
- [ ] 5. Capture, match the volume and measure
- [ ] 6. The person says: closer, the same or further away
- [ ] 7. If it gets worse, undo. If it works, add it to the vocabulary
```

## With a reference song or artist
Follow [target.md](reference/target.md): set the target, what can be read from the reference, separate mix from performance, and build it in phases from a copy of the template.

- Ask for the audio and the exact moment. Do not trust what you remember about their chain.
- Work only on the 3 traits that define that voice most. The timbre is not copied.

## References
- [vocabulary.md](reference/vocabulary.md): from word to knob.
- [target.md](reference/target.md): reaching the sound of a specific song.
