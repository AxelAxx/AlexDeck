#!/bin/sh
# Install cards (skills) into Claude Code (Linux/macOS).
#   sh install.sh                     every deck
#   sh install.sh fl-studio           one deck
#   sh install.sh safe-chain          one card
#   PROJECT=/path/to/repo sh install.sh fl-studio    into that repo's .claude/skills
set -eu
repo=$(cd "$(dirname "$0")" && pwd)
marker=".installed-from-alexdeck"
root="${PROJECT:+$PROJECT/.claude}"
root="${root:-$HOME/.claude}"
skills="$root/skills"

# Prints deck/card for a deck, for a card, or for everything when called without a name.
cards() {
  for md in "$repo"/decks/*/*/SKILL.md; do
    [ -f "$md" ] || continue
    rel=${md#"$repo/decks/"}; rel=${rel%/SKILL.md}
    if [ -z "${1:-}" ] || [ "${rel%%/*}" = "$1" ] || [ "${rel##*/}" = "$1" ]; then echo "$rel"; fi
  done
}

# Claude Code finds skills one level deep, so cards install flat and names must be unique.
clash=$(cards | sed 's|.*/||' | sort | uniq -d)
[ -z "$clash" ] || { echo "Two cards share the name: $clash" >&2; exit 1; }

if [ "$#" -eq 0 ]; then set -- ""; fi
rels=""
for wanted in "$@"; do
  found=$(cards "$wanted")
  [ -n "$found" ] || { echo "Unknown deck or card '$wanted'" >&2; exit 1; }
  rels="$rels $found"
done
# Check every card before touching anything.
for rel in $rels; do
  name=${rel##*/}
  dest="$skills/$name"
  # The path goes inside a quoted YAML string and a shell command line.
  case "$dest" in
    *\"* | *\'* | *\`* | *\$* | *\\*) echo "Install path contains a quote, backtick, dollar sign or backslash: $dest" >&2; exit 1 ;;
  esac
  for f in "$repo/decks/$rel"/workflows/*.js; do
    target="$root/workflows/${f##*/}"
    if [ -f "$f" ] && [ -e "$target" ] && ! grep -q "$name" "$target"; then
      echo "$target exists and does not belong to $name. Move it away first." >&2; exit 1
    fi
  done
  if [ -e "$dest" ] && [ ! -f "$dest/$marker" ]; then
    echo "$dest exists and was not installed by AlexDeck. Move it away first." >&2; exit 1
  fi
done

mkdir -p "$skills"
for rel in $rels; do
  src="$repo/decks/$rel"
  dest="$skills/${rel##*/}"
  staged="$dest.new"
  rm -rf "$staged"
  cp -R "$src" "$staged"
  # An update must not erase what the person filled in inside the installed copy.
  if [ -d "$dest/personal" ]; then
    rm -rf "$staged/personal"
    cp -R "$dest/personal" "$staged/personal"
  fi
  # Hook commands cannot use the skill-dir variable, so the absolute path is written now. awk with
  # a literal index() avoids sed's special characters in the path.
  SKILL_DEST="$dest" awk '{ out = ""; s = $0; t = "__SKILL_DIR__"; while ((i = index(s, t)) > 0) { out = out substr(s, 1, i - 1) ENVIRON["SKILL_DEST"]; s = substr(s, i + length(t)) } print out s }' "$src/SKILL.md" > "$staged/SKILL.md"
  printf 'source=%s\n' "$src" > "$staged/$marker"
  rm -rf "$dest"
  mv "$staged" "$dest"
  if [ -d "$dest/workflows" ]; then
    mkdir -p "$root/workflows"
    cp "$dest"/workflows/*.js "$root/workflows/"
  fi
  echo "Installed ${rel##*/} -> $dest"
done
echo "Restart Claude Code or run /reload-skills to pick up changes."
