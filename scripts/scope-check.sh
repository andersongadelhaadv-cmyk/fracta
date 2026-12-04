#!/usr/bin/env bash
# scope-check.sh [HASH_BASE] — v2 (03/12/2026, bloco da frota v4).
# Exit 1 se: controle do agente (hooks, settings, portão de merge, faixa) mudou fora da CI, teste
# existente foi alterado/removido, ou há segredo/dado pessoal no diff. Deleção de arquivo e diff grande
# viram AVISO. Imprime a faixa (scripts/faixa.sh). Não exige mais zona verde: o controle de faixa ALTA
# fica no merge (scripts/pode-mergear.sh). Usado pelo Stop hook, pelo pre-commit e pela CI. Não edite via agente.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# fail-closed: base invalida (scope-check-base-guard v1)
# Substitui a linha:  BASE="${1:-}"; [ "$BASE" = "sem-git" ] && BASE=""
# Antes: base invalida (hash com \r, BOM, commit inexistente) fazia todo
# `git diff ... 2>/dev/null` falhar calado e o script imprimia SCOPE OK.
RAW_BASE="${1:-}"; BASE="$RAW_BASE"
BASE="${BASE#$'\xEF\xBB\xBF'}"
BASE="${BASE%$'\n'}"; BASE="${BASE%$'\r'}"
BASE="${BASE#"${BASE%%[![:space:]]*}"}"; BASE="${BASE%"${BASE##*[![:space:]]}"}"
[ "$BASE" = "sem-git" ] && BASE=""
if [ "$(git rev-parse --is-inside-work-tree 2>/dev/null)" != "true" ]; then
  echo "BLOQUEADO: fora de um repositório git — a checagem não pode aprovar."; exit 1
fi
if [ -n "$RAW_BASE" ] && [ -z "$BASE" ] && [ "${RAW_BASE//[[:space:]]/}" != "sem-git" ]; then
  printf 'BLOQUEADO: base %q ficou vazia após limpeza — a checagem não pode aprovar sem base.\n' "$RAW_BASE"; exit 1
fi
case "$BASE" in *[[:cntrl:]]*|-*)
  printf 'BLOQUEADO: base %q contém caractere de controle ou começa com "-".\n' "$BASE"; exit 1;;
esac
if [ -n "$BASE" ] && ! git rev-parse --verify --quiet --end-of-options "${BASE}^{commit}" >/dev/null 2>&1; then
  printf 'BLOQUEADO: base %q não é um commit válido neste clone — a checagem não pode aprovar sem base. Humano: regrave .claude/run/hash-inicial (git rev-parse HEAD) ou confira o fetch da ref.\n' "$BASE"; exit 1
fi
# fim scope-check-base-guard
VIOL=0
CHANGED=$( { git diff --name-only ${BASE:+"$BASE"}; git diff --cached --name-only; git ls-files --others --exclude-standard; } 2>/dev/null | grep -vx '.claude/zona-verde' | grep -v '^\.claude/run/' | sort -u )

# Controles do agente: na CI aparecem no PR (faixa ALTA, exige ok-dono); fora dela, só o dono muda.
if [ "${CI:-}" != "true" ]; then
  while IFS= read -r f; do
    case "$f" in .claude/napkin.md) ;; .claude/*|.githooks/*|scripts/scope-check.sh|scripts/faixa.sh|scripts/pode-mergear.sh)
      echo "BLOQUEADO: controle do agente alterado: $f (só o dono altera; reverta e entregue o diff no relatório)."; VIOL=1;;
    esac
  done <<< "$CHANGED"
fi
printf '%s\n' "$CHANGED" | bash scripts/faixa.sh - 2>/dev/null | sed 's/^/  /'

LINES=$(git diff ${BASE:+"$BASE"} --numstat 2>/dev/null | awk '{s+=$1+$2} END{print s+0}'); UNTR=$(git ls-files --others --exclude-standard 2>/dev/null | grep -v '^\.claude/' | xargs -r cat 2>/dev/null | wc -l); LINES=$((LINES+UNTR))
[ "$LINES" -gt "${MAX_DIFF_LINES:-150}" ] && echo "AVISO: diff acumulado com $LINES linhas (> ${MAX_DIFF_LINES:-150}). Justifique no relatório." && [ "${STRICT_DIFF_SIZE:-0}" = "1" ] && VIOL=1

for f in $(git diff ${BASE:+"$BASE"} --name-only --diff-filter=MD 2>/dev/null | grep -E '(\.test\.|\.spec\.|__tests__/|/tests?/|_test\.(py|go)$|\.snap$|conftest\.py)' || true); do
  removed=$(git diff ${BASE:+"$BASE"} --numstat -- "$f" | awk '{print $2}')
  if [ "${removed:-0}" -gt 0 ] && [ "${ALLOW_TEST_EDIT:-0}" != "1" ]; then
    echo "BLOQUEADO: '$f' altera/remove $removed linha(s) de teste existente. Só o humano libera (ALLOW_TEST_EDIT=1 após revisar)."; VIOL=1
  fi
done

if git diff ${BASE:+"$BASE"} --name-only --diff-filter=D 2>/dev/null | grep -q .; then
  echo "AVISO: deleção de arquivo(s): $(git diff ${BASE:+"$BASE"} --name-only --diff-filter=D | tr '\n' ' '). Justifique no PR."
fi

# Segredos e dados pessoais nas linhas adicionadas
if git diff ${BASE:+"$BASE"} -- . ':(exclude)docs/protocolo' ':(exclude).claude' ':(exclude)scripts/scope-check.sh' ':(exclude)*/CLAUDE.md' ':(exclude)CLAUDE.md' 2>/dev/null | grep -E '^\+[^+]' | grep -Eq '(\b[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}\b|\b[0-9]{7}-[0-9]{2}\.[0-9]{4}\.[0-9]\.[0-9]{2}\.[0-9]{4}\b|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\beyJ[A-Za-z0-9_-]{30,}\.[A-Za-z0-9_-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY|(password|passwd|senha|secret|token|api[_-]?key)\s*[:=]\s*["'"'"'][^"'"'"']{6,}|://[^/[:space:]:]+:[^/[:space:]@]+@)'; then
  echo "BLOQUEADO: possível segredo ou dado pessoal (CPF, nº CNJ, chave, senha) nas linhas adicionadas. Remova antes de entregar."; VIOL=1
fi

if command -v gitleaks >/dev/null 2>&1; then gitleaks protect --staged --no-banner -q 2>/dev/null || { echo "BLOQUEADO: gitleaks encontrou segredo."; VIOL=1; }; fi

[ $VIOL -eq 0 ] && echo "SCOPE OK ($(echo "$CHANGED" | grep -c .) arquivo(s) alterado(s), $LINES linhas desde ${BASE:-HEAD})"
exit $VIOL
