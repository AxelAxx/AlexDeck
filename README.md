<h1 align="center"><img src="docs/assets/alexdeck.webp" alt="AlexDeck: Claude skills you collect like cards"></h1>

<p align="center"><b>Give Claude a hand of cards.</b><br>Each card teaches it one job. Each deck covers one craft, from mixing a voice to auditing a codebase.</p>

## How it plays

![A deck is a topic, a card is a skill, and you play it in Claude by calling it by name](docs/assets/how-it-works.webp)

| | |
|---|---|
| **A card is a skill** | A folder with the steps, the rules and sometimes the scripts for one job. It also says what Claude must never do |
| **A deck is a topic** | Cards made to work together. Install the whole deck or just one card |
| **You play by asking** | Say what you need in your own words and Claude picks the card |
| **You keep the last word** | Claude does the measuring and the legwork. The decisions stay with you |

## Pick a deck

### [FL Studio →](decks/fl-studio/README.md)

[![FL Studio: five cards to prep and mix a voice](docs/assets/deck-fl-studio.webp)](decks/fl-studio/README.md)

Mix a voice with Claude: it asks about the song, prepares the take, looks for the sound and turns the knobs in FL. You listen and decide.

**5 cards** · first version · in English, answers in your language

[Watch the 2-minute video](decks/fl-studio/README.md#watch-it-in-two-minutes) · [See a song step by step](decks/fl-studio/README.md#a-song-in-six-steps) · [How it connects to FL over MCP](decks/fl-studio/README.md#how-claude-connects-to-fl-studio) · [Set it up](decks/fl-studio/README.md#setup)

### [SecAudit →](decks/secaudit/README.md)

[![Security: one card to audit a whole repository](docs/assets/deck-secaudit.webp)](decks/secaudit/README.md)

A deep security audit of a whole repository. Agents look for ways in, others try to refute each finding, and nothing is fixed until you choose.

**1 card** · v0.2 · in English

[See the audit step by step](decks/secaudit/README.md#how-it-works) · [Levels and what they cost](decks/secaudit/README.md#levels) · [Safety rules](decks/secaudit/README.md#safety-rules)

## Install

You need [Claude Code](https://code.claude.com/docs/en/overview). Clone this repo and run one line in its folder.

| | Windows | Linux and macOS |
|---|---|---|
| One deck | `.\install.ps1 -Name fl-studio` | `sh install.sh fl-studio` |
| One card | `.\install.ps1 -Name safe-chain` | `sh install.sh safe-chain` |
| Everything | `.\install.ps1` | `sh install.sh` |

This installs the cards for Claude Code, in `~/.claude/skills/`. It never replaces a skill you made by hand, and an update keeps your `personal/` folders. For claude.ai and Cowork, upload each card folder as a ZIP to your Claude account.

## Your data stays yours

The cards are templates: you add your own values. What belongs to one person (a voice profile, plugin settings, a project's tracks) goes in a `personal/` folder that git ignores. Each card that needs one brings empty templates in `personal-example/`.

## Add a deck

1. Create `decks/<topic>/` with a `README.md` that explains the deck.
2. Add one folder per card, each with its `SKILL.md`. Card names must be unique in the whole repo.
3. Copy a block in **Pick a deck** and point it at the new deck.

Scripts have their tests in `tests/<topic>/`:

- FL Studio: `pip install -r decks/fl-studio/safe-chain/scripts/requirements.txt pytest`, then `python -m pytest tests/fl-studio`.
- SecAudit: `node --test "tests/**/*.test.mjs"`.
