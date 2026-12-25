---
name: fl-mixer
description: Connects to FL Studio through the fl-studio MCP, reads the mixer and the plugins and moves knobs on a copy of the project, with read-back, measurement and undo. Use when the person asks to connect to FL, to read or adjust their vocal chain, the mixer or the master, or when another mixing skill needs to read or change something in FL, in any language.
---

# FL mixer: mixing in FL Studio over MCP

Preparing the voice belongs to `safe-chain`; character and reference voices belong to `vocal-target`. This skill provides the connection, the reading, the changes and the measurement.

Always answer in the language the person writes in, directly and honestly. Work with measured values, not assumptions.

## Environment (Windows)
If `personal/` exists, read it first: it holds the MCP folder, the project, the tracks and the mixing rules. If it does not exist, copy `personal-example/` to `personal/` and fill it in with the person. Do not make up what is missing.

- MCP: flstudio-mcp 2.0.0 (commit 8abde80); its folder is in `personal/environment.md`. Tools `mcp__remote-devices__fl-studio__*` (load them with ToolSearch "fl-studio").
- If Claude Desktop is the Microsoft Store version: in its `claude_desktop_config.json`, the `fl-studio` entry must have `FLSTUDIO_MCP_TRANSPORT=daemon` (with `tcp`, Claude Desktop keeps the MIDI ports and receives nothing). It needs the `scripts\start_daemon.bat` daemon open **before** Claude Desktop is opened.
- Local patch in `src\fl_studio_mcp\connection.py` (`fetch_all_pages`): `or not chunk` was removed from the "no forward progress" condition, because VSTs have 4240 parameter slots and the empty pages cut the reading short. If the MCP is reinstalled or updated, apply it again and restart Claude Desktop.
- loopMIDI with ports `FLStudioMCP RX` and `FLStudioMCP TX`. It must start **before** FL.
- MIDI Settings: Input RX (Controller type FLStudioMCP, port 42), Output TX (port 42). **In Output, `FLStudioMCP RX` must NOT have a port** (it must show `---`): if it has one, FL answers through RX and `fl_ping` returns NO_HEARTBEAT. To remove it: select RX in Output and drag the Port field down to `---`.
- The text strings of the values arrive one step late: read back with `fl_plugin_find_params` after writing.
- Each plugin maps its units to a normalised value in its own way. Measure it once and write it down in `personal/environment.md`.

## 1. Startup: you initialise everything
When the skill starts, Claude gets the environment ready without the person opening anything. They only accept the computer control permission (and the administrator one if Windows asks).

1. `fl_ping`. If it is already READY, skip to section 2 of this guide.
2. Load the computer-use skill and ask for access in **a single request** to: loopMIDI, File Explorer and FL Studio.
3. **loopMIDI:** open it (`open_application`). Check in its window that `FLStudioMCP RX` and `FLStudioMCP TX` are there. If they are missing, type each name in "New port-name" and press +. Leave loopMIDI open (minimised).
4. **Daemon:** in File Explorer, go to the MCP folder, `scripts\`, and double-click `start_daemon.bat`. Leave its window open.
   - If it shows "MIDI bridge open" without errors: correct.
   - If it shows `WinError 10048`: a daemon was already running. Close that new window and continue; if `fl_ping` then returns NO_HEARTBEAT, that old daemon holds old ports (see below).
5. **FL Studio:** open it **after** loopMIDI. If it was already open from before the ports existed, close it and open it again. Load the project the person named (File → Open or recent files) and close any notice.
6. Wait for it to load and run `fl_ping` again.
7. If it is not READY, act according to `status`:
   - **NO_HEARTBEAT:** first check in FL → Options → MIDI Settings that in Output only TX has port 42 (RX with `---`). Then, View → Script output → FLStudioMCP tab → Reload script, and ping again.
   - **NO_HEARTBEAT that persists after `WinError 10048`:** an old MCP process holds old ports. Claude Desktop and FL have to be closed and `fl-studio-mcp*.exe` ended, which cuts this chat: ask the person to do it, with numbered steps.
   - **FL_BUSY:** a dialog is open in FL; close it.
8. Do not retry in a loop. One retry after each fix; if it fails twice, explain what is missing.

## 2. Read before touching
- `fl_get_project_state`, `fl_get_mixer_state`, `fl_get_routing_all`.
- On the voice track and the buses (chain, vocal bus, sends): `fl_plugin_list` and `fl_plugin_get_params` for each plugin.
- Record the real chain (track, slot, plugin, key values) before changing anything.

## 3. Change
- Always work on a **copy** of the project the person indicated. Do not save the project unless they ask.
- One plugin at a time. Several knobs of the same plugin: `fl_plugin_set_params` (a single undo). Values in real units: `fl_plugin_set_param_value`.
- Trust the read-back (`verified`), not what you asked for. If a parameter does not accept the value, tell the person.
- Undo: `fl_rollback_last_change` (same session and project). Warn before using `fl_undo`.
- The API cannot load or replace plugins, or export: do it with computer control or ask the person.
- Consistent gain staging: if a change alters a plugin's output level, compensate so that the next one receives the same.

## 4. Measure (capture → measure → adjust loop)
If a recorder is mounted in the mixer, play 15 to 30 s and read the WAV it records (preferred route, **not tried yet**). Otherwise, export:
1. Export `Vocals.wav` with the master plugins disabled and the vocals soloed. Through computer control (File → Export) or by asking the person.
2. Bring the file into the container (device_stage_files if it is in a connected folder, or have the person attach it).
3. Measure in Python: LUFS, band balance relative to 0.9–2 kHz, sibilance index, mono. Compare with the reference or the agreed target.
4. Turn the difference into concrete knob changes and apply them. At most 3 changes per round.

## 5. Mixing rules
Those in `personal/environment.md` rule. If there are none:
- The original template is not touched; new sounds go on copies with their own name.
- Understanding the lyrics comes before volume.
- For density, use parallel, a leveller and saturation before raising ratios.
- The bottleneck is usually the capture and the room: say so when that is the case.

## 6. When you finish
- Sum up in a few lines what changed (plugin, parameter, before → after) and what was measured.
- Update or create the song's document in the mixing project with the final values.
