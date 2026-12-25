# Reaching the sound of a specific song

Status: design, **not validated**. It comes after the pre-chain is validated.

## 1. Set the target
Ask the person for what is missing, in a single message:
- The song, the exact minute and the audio (the best quality they have; official acapella if there is one).
- What they like about that voice, in their own words ("a bit high", "thin", "that saturation").

Pick 15 to 30 s with the voice as alone as possible. It is a reference for **that** song: it does not carry over to the next one.

## 2. What can be read from the reference
The reference is usually the full, mastered mix. Whatever a voice separated from the beat says is only a guide.

| Trait | Confidence | How to read it |
|---|---|---|
| Balance between areas (body, presence, brightness) | Medium | Only where the voice dominates. Measure how much beat leaks into each area and discard the area if it is close to the voice |
| Type of effect (echo, doubles, panning) | Medium | Gaps and ends of phrases, checked by ear against the original mix |
| Sibilance and very high frequencies | Low | Separation alters them. Do not set a numeric target |
| Distortion | Low | By ear on the original: separation adds dirt too |
| Compression | Low | The master compresses as well. Do not copy figures |
| Plugins and settings they used | None | They cannot be deduced from audio. Only from a source (video, interview), and quoting it |

## 3. Where each trait comes from
Before moving a knob, separate the origin:

| Origin | Example in a "thin" voice | What to do |
|---|---|---|
| Performance | Sings higher, softer or breathier | Tell the person: it is achieved when recording |
| Pitch or formants | Voice pitched up or formant moved | Ask. By default, do not move formants on the lead |
| Mix | Less body, saturation, more brightness | Work on it in the chain |

Compare the average note of both as well: a low-cut filter copied from someone who sings higher eats the fundamental of the person singing.

## 4. Build it
1. Duplicate the template and name it after the song. The original is not touched.
2. Choose the **3 traits** that define that voice most. Ignore the rest.
3. Work in this order, measuring and doing an A/B at equal volume after each phase: body → presence → saturation → brightness and sibilance → space.
4. Use the template's controls first. An added or replaced plugin is marked as **optional**.
5. After each saturation or EQ change, match the output so that the plugins after it receive the same level.

**The pre-chain does not change because of the target.** Character is created in the chain, never before it.

## 5. Stop and save
- Stop when the person says it is going where they want, not when the numbers match.
- If it does not get closer after 3 rounds, the trait belongs to performance, pitch or capture. Say so.
- Save in the song folder: reference and minute, the 3 traits, changes (plugin, knob, before → after) and what the person said. If a change works on several songs, move it to `personal/vocabulary.md`.
