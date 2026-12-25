[← All decks](../../README.md)

# FL Studio: mix a voice with Claude

Five skills that take a recorded voice, prepare it for a vocal chain and move it towards the sound you want. Claude reads and turns the knobs in FL Studio; you listen and decide.

![FL Studio deck: five cards to prep and mix a voice](../../docs/assets/deck-fl-studio.webp)

> [!IMPORTANT]
> **This is a template. It comes with no voice profile and no chain settings.** You add your own mic, voice, plugins and mixer tracks before you mix. See [Make it yours](#make-it-yours).

> **Status: first version.** The voice meter is tested. The skills have not been used on a full song yet. `fl-mixer` comes from a skill already in use.

**On this page:** [Video](#watch-it-in-two-minutes) · [The cards](#the-cards) · [A song in six steps](#a-song-in-six-steps) · [How it connects](#how-claude-connects-to-fl-studio) · [Setup](#setup) · [Use it](#use-it) · [Make it yours](#make-it-yours) · [Limits](#limits)

## Watch it in two minutes

[![Play the two-minute video: how the five skills work together in FL Studio](../../docs/assets/video-fl-studio.webp)](../../docs/assets/video-fl-studio.mp4)

English narration (synthetic voice) with captions. The answers and changes on screen are examples, not results from a real song. If it does not play in the page, [download it](../../docs/assets/video-fl-studio.mp4?raw=true) (8 MB).

## The cards

<table>
<tr>
<td width="33%"><a href="mix-engineer/SKILL.md"><img src="../../docs/assets/card-mix-engineer.webp" alt="mix-engineer runs the session: opens the song, hands the work to the other cards and closes each phase"></a></td>
<td width="33%"><a href="song-brief/SKILL.md"><img src="../../docs/assets/card-song-brief.webp" alt="song-brief asks before touching: what the song conveys, how it is sung, how it was recorded"></a></td>
<td width="33%"><a href="safe-chain/SKILL.md"><img src="../../docs/assets/card-safe-chain.webp" alt="safe-chain guards the input: brings the take to the level the chain expects"></a></td>
</tr>
<tr>
<td><a href="vocal-target/SKILL.md"><img src="../../docs/assets/card-vocal-target.webp" alt="vocal-target finds the sound: turns words or a reference song into knob changes"></a></td>
<td><a href="fl-mixer/SKILL.md"><img src="../../docs/assets/card-fl-mixer.webp" alt="fl-mixer moves the knobs: reads the mixer, changes values over MCP and checks them"></a></td>
<td valign="top"><b>Click a card to read its skill.</b><br><br>Talk to them in your own language: they are written in English and answer in yours.<br><br>They run in your conversation, not in a separate agent. Mixing is back and forth, and a subagent would start without knowing what you already said.</td>
</tr>
</table>

## A song in six steps

```mermaid
flowchart TD
  S(["You: let's mix this song"]) --> A["1 · song-brief<br/>Ask style, delivery and how it was recorded"]
  A --> B["2 · fl-mixer<br/>Connect and read a copy of the project"]
  B --> C["3 · safe-chain<br/>Measure the take against the profile"]
  C --> Q{"Does the take<br/>need anything?"}
  Q -- No --> D["4 · fl-mixer<br/>Adjust the chain inside the beat"]
  Q -- Yes --> F["Turn on only that,<br/>then measure again"] --> D
  D --> E["5 · vocal-target<br/>Up to three changes towards the sound"]
  E --> H{"You listen at<br/>equal volume"}
  H -- Not there yet --> E
  H -- That's it --> G["6 · fl-mixer<br/>Check the final export"]
  classDef brief fill:#B79BFF,stroke:#17122B,color:#17122B
  classDef mixer fill:#35B7F0,stroke:#17122B,color:#17122B
  classDef chain fill:#19B58E,stroke:#17122B,color:#17122B
  classDef target fill:#FFC928,stroke:#17122B,color:#17122B
  class A brief
  class B,D,G mixer
  class C,F chain
  class E target
```

`mix-engineer` runs the whole path and decides when to move on. Two rules hold at every step: work on a copy of the project, and if the measurement and your ear disagree, your ear wins.

## How Claude connects to FL Studio

MCP is the standard way to give Claude tools from another program. Here a small server on your computer turns Claude's requests into MIDI messages that a script inside FL understands.

```mermaid
flowchart TB
  C["Claude<br/>with the skills"] <-- "MCP" --> M["flstudio-mcp<br/>server on your PC"]
  M -- "FLStudioMCP RX" --> L["loopMIDI<br/>virtual MIDI cable"]
  L -- "FLStudioMCP TX" --> M
  L <-- "MIDI" --> F["Script inside<br/>FL Studio"]
  F <--> X["Mixer, plugins<br/>and knobs"]
  X -. "voice as a WAV file" .-> R["Recorder plugin<br/>in the mixer"]
  R -. "measured by safe-chain" .-> C
  classDef you fill:#2437E8,stroke:#17122B,color:#FFFFFF
  classDef mid fill:#F6F7FC,stroke:#17122B,color:#17122B
  classDef fl fill:#35B7F0,stroke:#17122B,color:#17122B
  class C you
  class M,L,R mid
  class F,X fl
```

- **Solid lines** carry commands: read a value, turn a knob, read it back.
- **Dotted lines** carry sound. MCP does not transport audio, so Claude measures a WAV file. The recorder route is designed but not tried yet; until then, export the voice from FL.

What happens when you ask for one change:

```mermaid
sequenceDiagram
  actor You
  participant Claude
  participant Server as flstudio-mcp
  participant FL as FL Studio
  You->>Claude: Make it silkier
  Claude->>Server: Read the de-esser
  Server->>FL: MIDI request
  FL-->>Server: Current value
  Server-->>Claude: Current value
  Claude->>Server: Lower the threshold 2 dB
  Server->>FL: Turn the knob
  FL-->>Server: Value read back
  Server-->>Claude: Confirmed
  Claude->>You: Done. Compare before and after
```

## Setup

You need Windows, FL Studio and Claude Desktop. Python 3.10+ is only for the voice meter.

1. **Install the cable.** Install [loopMIDI](https://www.tobias-erichsen.de/software/loopmidi.html) and create two ports with these exact names: `FLStudioMCP RX` and `FLStudioMCP TX`.
2. **Install the server.** Follow the instructions of [flstudio-mcp](https://github.com/rosasynthesiz/flstudio-mcp). It is a third-party project: review it before you install it. These skills were written against version 2.0.0.
3. **Tell FL about it.** In *Options → MIDI Settings*, use the same port number on both sides:

   | List | Port name | Controller type | Port |
   |---|---|---|---|
   | Input | `FLStudioMCP RX` | FLStudioMCP | 42 |
   | Output | `FLStudioMCP TX` | | 42 |
   | Output | `FLStudioMCP RX` | | none, it must show `---` |

4. **Add your values.** In each skill that has a `personal-example/` folder, copy it to `personal/` and fill it in. [Make it yours](#make-it-yours) lists what goes where.
5. **Add the skills.** For Claude Code, run this in the repo folder:

   ```powershell
   .\install.ps1 -Name fl-studio
   ```

   For claude.ai and Cowork, upload each skill folder as a ZIP to your Claude account.
6. **Open things in order:** loopMIDI, then the server if it runs as a daemon, then Claude Desktop and FL Studio.
7. **Check it.** Ask Claude to connect to FL. The ping must answer `READY`.

<details>
<summary><b>It does not answer READY</b></summary>

| You see | Try |
|---|---|
| `NO_HEARTBEAT` | Check that `FLStudioMCP RX` has no port in the Output list. Then reload the script in *View → Script output* |
| `FL_BUSY` | Close the dialog that is open in FL |
| No MIDI with the Microsoft Store version of Claude Desktop | Run `scripts\start_daemon.bat` before Claude Desktop and set `FLSTUDIO_MCP_TRANSPORT=daemon` |

[`fl-mixer`](fl-mixer/SKILL.md) has the full list, and Claude follows it by itself.
</details>

## Use it

Start with `mix-engineer`, or just say what you want:

| You say | Skill that answers |
|---|---|
| "Start a new song" | `mix-engineer`, then `song-brief` |
| "Prepare this take, I sang very close on purpose" | `safe-chain`, which leaves the closeness alone |
| "I want a more spacious delay" | `vocal-target` |
| "I want the voice to feel like this song" | `vocal-target`, on a copy of the template |
| "What is on the vocal channel?" | `fl-mixer` |

## Make it yours

The instructions are general and the templates are empty. What belongs to one voice goes in a `personal/` folder inside each skill:

| Skill | You fill in |
|---|---|
| `song-brief` | Your mic, your preamp and what you never change |
| `safe-chain` | Your voice profile and what your chain already fixes |
| `vocal-target` | Your words, translated to your knobs |
| `fl-mixer` | Your project, your mixer tracks and your mixing rules |

Copy `personal-example/` to `personal/` in each skill and fill it in, or let Claude do it with you. To measure your profile, run this in the `safe-chain` folder with the raw take your chain was tuned on:

```
python scripts/voice_profile.py build personal/chain_profile.json --role lead --mic "YOUR MIC" take.wav
```

Once installed, edit the `personal/` folder of the installed copy: updates keep that one. On claude.ai and Cowork, upload the ZIP again after a change.

## Limits

- Claude measures, it does not hear like you do. Taste is your job.
- It cannot load plugins or export through MCP. You do that, or allow computer control.
- EQ cannot remove a bad room. If the capture is the problem, the skill says so.
- The EQ and compression limits are starting points until they are compared by ear.
