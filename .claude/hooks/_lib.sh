#!/usr/bin/env bash
# Funções comuns dos hooks do Protocolo Anti-Quebra. Não edite via agente.
PY=$(command -v python3 || command -v python || command -v py || echo python3)
json_get() { # json_get <campo.pontuado>  (lê JSON do stdin salvo em $INPUT)
  "$PY" -c '
import sys, json
d = json.loads(sys.argv[1] or "{}")
for k in sys.argv[2].split("."):
    d = d.get(k, {}) if isinstance(d, dict) else {}
print(d if isinstance(d, str) else "")' "$INPUT" "$1" 2>/dev/null
}
repo_root() { git rev-parse --show-toplevel 2>/dev/null || pwd; }
rel_path() { "$PY" -c '
import os,sys
try: r=os.path.relpath(os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]))
except ValueError: r="../fora-do-repo"
print(r.replace("\\","/"))' "$1" "$2"; }
load_env() { ROOT=$(repo_root); [ -f "$ROOT/.claude/protocolo.env" ] && . "$ROOT/.claude/protocolo.env"; }
log_block() { ROOT=$(repo_root); mkdir -p "$ROOT/.claude/run"; echo "$(date '+%F %T') $1" >> "$ROOT/.claude/run/blocked.log"; }
