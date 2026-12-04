#!/usr/bin/env bash
# SessionStart: grava hash inicial, branch, ambiente e baseline de testes (o que já falhava, já falhava).
set -uo pipefail
. "$(dirname "$0")/_lib.sh"; load_env
ROOT=$(repo_root); RUN="$ROOT/.claude/run"; mkdir -p "$RUN"
git -C "$ROOT" rev-parse HEAD > "$RUN/hash-inicial" 2>/dev/null || echo "sem-git" > "$RUN/hash-inicial"
BR=$(git -C "$ROOT" branch --show-current 2>/dev/null || echo "?")
echo "=== PROTOCOLO ANTI-QUEBRA — sessão iniciada ==="
echo "Repositório: $(basename "$ROOT") | Branch: $BR | Hash inicial: $(cat "$RUN/hash-inicial")"
echo "Host: $(hostname) | NODE_ENV=${NODE_ENV:-<vazio>} | APP_ENV=${APP_ENV:-<vazio>}"
if [ "$BR" = "main" ] || [ "$BR" = "master" ] || [ "$BR" = "prod" ] || [ "$BR" = "production" ]; then
  echo "ATENÇÃO: você está na branch '$BR'. Crie um branch/worktree do ticket antes de editar: git switch -c fix/<slug>"
fi
echo "Edição livre no repositório, menos: controles do agente (.claude/, .githooks/, scripts de portão: só o dono)"
echo "e Zona Vermelha (CI, segredos: liberação por cartão via .claude/zona-verde)."
if [ -s "$ROOT/.claude/zona-verde" ] && grep -qvE '^\s*(#|$)' "$ROOT/.claude/zona-verde"; then
  echo "Vermelha liberada nesta branch: $(grep -vE '^\s*(#|$)' "$ROOT/.claude/zona-verde" | tr -d '\r' | tr '\n' ' ')"
fi
echo "Merge pelo agente só via scripts/pode-mergear.sh (CI verde; MÉDIA/ALTA com revisão; ALTA com etiqueta ok-dono)."
if [ -n "${TEST_CMD:-}" ]; then
  echo "Baseline de testes: rodando '$TEST_CMD' (timeout ${BASELINE_TIMEOUT:-180}s)..."
  ( cd "$ROOT" && timeout "${BASELINE_TIMEOUT:-180}" bash -c "$TEST_CMD" > "$RUN/baseline-tests.log" 2>&1; echo "exit=$?" >> "$RUN/baseline-tests.log" ) </dev/null >/dev/null 2>&1 &
  disown 2>/dev/null || true
  echo "Leia .claude/run/baseline-tests.log ANTES de editar (so esta completo quando a ultima linha for exit=N)."
else
  echo "TEST_CMD não definido em .claude/protocolo.env — sem baseline automático (isso é pergunta BLOQUEANTE na Fase 1)."
fi
echo "Leia docs/protocolo/02-ambiente-dados-seguranca.md e 04-proibicoes.md antes de qualquer edição."
exit 0
