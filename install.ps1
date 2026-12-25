<#
.SYNOPSIS
  Install cards (skills) into Claude Code.
.EXAMPLE
  .\install.ps1                      # every deck
.EXAMPLE
  .\install.ps1 -Name fl-studio      # one deck
.EXAMPLE
  .\install.ps1 -Name safe-chain     # one card
.EXAMPLE
  .\install.ps1 -Name fl-studio -Project C:\path\to\repo   # into that repo's .claude/skills
#>
param(
  [string[]]$Name = @(),
  [string]$Project = ""
)
$ErrorActionPreference = "Stop"
$marker = ".installed-from-alexdeck"
$base = if ($Project) { (Resolve-Path $Project).Path } else { $HOME }
$root = Join-Path $base ".claude"
$skills = Join-Path $root "skills"
$workflows = Join-Path $root "workflows"

function Get-CardWorkflow([string]$path) {
  $dir = Join-Path $path "workflows"
  if (Test-Path $dir) { Get-ChildItem $dir -Filter *.js }
}

$all = @(foreach ($deck in Get-ChildItem (Join-Path $PSScriptRoot "decks") -Directory) {
  foreach ($card in Get-ChildItem $deck.FullName -Directory) {
    if (Test-Path (Join-Path $card.FullName "SKILL.md")) {
      [pscustomobject]@{ Name = $card.Name; Deck = $deck.Name; Path = $card.FullName }
    }
  }
})
# Claude Code finds skills one level deep, so cards install flat and names must be unique.
$clash = @($all | Group-Object Name | Where-Object Count -gt 1)
if ($clash) { throw "Two cards share the name: $($clash.Name -join ', ')" }

$selected = if ($Name.Count -eq 0) { $all } else {
  foreach ($wanted in $Name) {
    $found = @($all | Where-Object { $_.Name -eq $wanted -or $_.Deck -eq $wanted })
    if (-not $found) { throw "Unknown deck or card '$wanted'. Available: $($all.Name -join ', ')" }
    $found
  }
}
# Check every card before touching anything.
foreach ($card in $selected) {
  $dest = Join-Path $skills $card.Name
  # The path goes inside a quoted YAML string and a shell command line.
  if ($dest -match "[`"'``$]") { throw "Install path contains a quote, backtick or dollar sign: $dest" }
  foreach ($f in Get-CardWorkflow $card.Path) {
    $target = Join-Path $workflows $f.Name
    if ((Test-Path $target) -and -not ([IO.File]::ReadAllText($target).Contains($card.Name))) {
      throw "$target exists and does not belong to $($card.Name). Move it away first."
    }
  }
  if ((Test-Path $dest) -and -not (Test-Path (Join-Path $dest $marker))) {
    throw "$dest exists and was not installed by AlexDeck. Move it away first."
  }
}

New-Item -ItemType Directory -Force $skills | Out-Null
foreach ($card in $selected) {
  $dest = Join-Path $skills $card.Name
  $staged = "$dest.new"
  if (Test-Path $staged) { Remove-Item -Recurse -Force $staged }
  Copy-Item -Recurse $card.Path $staged
  # An update must not erase what the person filled in inside the installed copy.
  $personal = Join-Path $dest "personal"
  $stagedPersonal = Join-Path $staged "personal"
  if (Test-Path $personal) {
    if (Test-Path $stagedPersonal) { Remove-Item -Recurse -Force $stagedPersonal }
    Copy-Item -Recurse $personal $stagedPersonal
  }
  # Hook commands cannot use the skill-dir variable, so the absolute path is written now.
  $skillMd = Join-Path $staged "SKILL.md"
  $text = [IO.File]::ReadAllText($skillMd).Replace("__SKILL_DIR__", ($dest -replace '\\', '/'))
  [IO.File]::WriteAllText($skillMd, $text, (New-Object Text.UTF8Encoding $false))
  Set-Content -Path (Join-Path $staged $marker) -Encoding utf8 -Value "source=$($card.Path)"
  if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
  Move-Item $staged $dest
  foreach ($f in Get-CardWorkflow $dest) {
    New-Item -ItemType Directory -Force $workflows | Out-Null
    Copy-Item -Force $f.FullName (Join-Path $workflows $f.Name)
  }
  Write-Output "Installed $($card.Name) -> $dest"
}
Write-Output "Restart Claude Code or run /reload-skills to pick up changes."
