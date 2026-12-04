#!/usr/bin/env bash
# Stop: impede encerrar a resposta com o escopo violado. Evita loop com stop_hook_active.
set -uo pipefail
. "$(dirname "$0")/_lib.sh"
INPUT=$(cat)
ACTIVE=$("$PY" -c 'import sys,json; print(str(json.loads(sys.argv[1] or "{}").get("stop_hook_active", False)).lower())' "$INPUT" 2>/dev/null)
[ "$ACTIVE" = "true" ] && exit 0
ROOT=$(repo_root); BASE=$(cat "$ROOT/.claude/run/hash-inicial" 2>/dev/null || echo "")
# Sem alterações = nada a auditar
if [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=all 2>/dev/null)" ]; then exit 0; fi
OUT=$(cd "$ROOT" && bash scripts/scope-check.sh "$BASE" 2>&1); RC=$?
if [ $RC -ne 0 ]; then
  log_block "stop: escopo violado"
  printf 'ENTREGA BLOQUEADA pelo scope-check:\n%s\n\nReverta o excedente (git checkout -- <arquivo> para arquivos existentes; remova arquivos novos que você criou fora da zona) ou emita PEDIDO DE AUTORIZAÇÃO DE FRONTEIRA. Depois inclua a saída de scope-check no RELATÓRIO DE ENTREGA.\n' "$OUT" >&2
  exit 2
fi
exit 0
