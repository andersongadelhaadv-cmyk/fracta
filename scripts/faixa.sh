#!/usr/bin/env bash
# faixa.sh [BASE] — classifica a faixa de risco (bloco da frota, §1) pelos caminhos alterados.
# Lê os arquivos alterados desde BASE (ou de stdin, se BASE for "-") e imprime:
#   FAIXA=BAIXA|MEDIA|ALTA
#   ALTA: <arquivo>      (um por linha, os que puseram a faixa em ALTA)
# Padrões genéricos aqui; os do produto em .claude/faixa-alta e .claude/faixa-baixa (globs, um por linha).
# Vale a faixa mais alta tocada. Arquivo que não casa com nada é MÉDIA. Usado pela CI e pelo scope-check.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
BASE="${1:-}"
if [ "$BASE" = "-" ]; then
  CHANGED=$(cat)
else
  CHANGED=$( { git diff --name-only ${BASE:+"$BASE"}; git diff --cached --name-only; git ls-files --others --exclude-standard; } 2>/dev/null | sort -u )
fi

ALTA_GEN=(
  'prisma/**' '**/prisma/**' '**/migrations/**' 'migrations/**' '.github/**' 'infra/**' '**/nginx/**' 'nginx*'
  'Dockerfile*' '**/Dockerfile*' 'docker-compose*' '**/docker-compose*' 'deploy/**'
  '.env*' '**/.env*' '*.pem' '*.key' '.claude/**' '.githooks/**' 'scripts/deploy*' 'scripts/rollback*'
  'scripts/scope-check.sh' 'scripts/faixa.sh' 'scripts/pode-mergear.sh'
  'package.json' '**/package.json' 'package-lock.json' 'pnpm-lock.yaml' 'yarn.lock'
  '**/auth/**' '**/guards/**' '**/rbac/**' '**/middleware/auth*'
)
BAIXA_GEN=( 'docs/**' '*.md' '**/*.md' 'public/**' '**/public/**' 'test/**' 'tests/**' '**/__tests__/**' '**/*.test.*' '**/*.spec.*' '**/*.css' )

ler_globs() { [ -f "$1" ] && grep -vE '^\s*(#|$)' "$1" | tr -d '\r' | sed 's/[[:space:]]*$//'; }
mapfile -t ALTA_PROD < <(ler_globs .claude/faixa-alta)
mapfile -t BAIXA_PROD < <(ler_globs .claude/faixa-baixa)

shopt -s globstar extglob
casa() { # casa <arquivo> <glob...>
  local f="$1"; shift
  for p in "$@"; do
    [ -z "$p" ] && continue
    case "$p" in */) p="${p}**";; esac
    # shellcheck disable=SC2053
    [[ "$f" == $p ]] && return 0
    # '**/x' também casa 'x' na raiz
    [[ "$p" == '**/'* ]] && [[ "$f" == ${p#\*\*/} ]] && return 0
  done
  return 1
}

FAIXA=BAIXA; ALTAS=()
while IFS= read -r f; do
  [ -z "$f" ] && continue
  if casa "$f" "${ALTA_GEN[@]}" "${ALTA_PROD[@]}"; then ALTAS+=("$f"); FAIXA=ALTA
  elif casa "$f" "${BAIXA_GEN[@]}" "${BAIXA_PROD[@]}"; then :
  elif [ "$FAIXA" = BAIXA ]; then FAIXA=MEDIA
  fi
done <<< "$CHANGED"

echo "FAIXA=$FAIXA"
for f in "${ALTAS[@]}"; do echo "ALTA: $f"; done
exit 0
