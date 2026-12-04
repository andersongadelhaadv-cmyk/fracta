#!/usr/bin/env bash
# PostToolUse (Edit|Write|MultiEdit): mostra quantas linhas o arquivo realmente mudou (detecta formatador/hook de save).
set -uo pipefail
. "$(dirname "$0")/_lib.sh"
INPUT=$(cat); FILE=$(json_get tool_input.file_path); [ -z "$FILE" ] && exit 0
ROOT=$(repo_root); REL=$(rel_path "$FILE" "$ROOT"); BASE=$(cat "$ROOT/.claude/run/hash-inicial" 2>/dev/null || echo HEAD)
STAT=$(git -C "$ROOT" diff --numstat "$BASE" -- "$REL" 2>/dev/null | awk '{print "+"$1" -"$2}')
[ -z "$STAT" ] && STAT="(arquivo novo ou fora do git)"
TOTAL=$(git -C "$ROOT" diff --numstat "$BASE" 2>/dev/null | awk '{s+=$1+$2} END{print s+0}')
echo "EDIT-AUDIT $REL: $STAT | acumulado desde o hash inicial: $TOTAL linhas (limite ~150). Se mudou mais linhas do que você escreveu, um formatador agiu: reverta o arquivo e reaplique só o trecho."
exit 0
