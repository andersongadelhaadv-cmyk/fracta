#!/usr/bin/env bash
# PreToolUse (Edit|Write|MultiEdit|NotebookEdit) — v2 (03/12/2026, bloco da frota v4).
# Edição é livre no repositório, menos em dois grupos:
#   TRAVA     — os próprios controles (hooks, settings, git hooks, portão de merge, classificador de faixa).
#               Nunca pelo agente; só o dono, pelo editor ou pelo GitHub.
#   VERMELHA  — CI, segredos e chaves. Liberada se o caminho casar com uma linha de .claude/zona-verde,
#               e o agente só grava a zona-verde com liberação por cartão (liberacao_cartao.py, E2.1).
# O resto (inclusive código de faixa ALTA) se edita sem pedir: o controle de ALTA fica no merge
# (scripts/pode-mergear.sh exige revisão e a etiqueta ok-dono). Exit 2 = bloqueia.
set -uo pipefail
. "$(dirname "$0")/_lib.sh"
INPUT=$(cat)
FILE=$(json_get tool_input.file_path); [ -z "$FILE" ] && FILE=$(json_get tool_input.notebook_path)
[ -z "$FILE" ] && exit 0
ROOT=$(repo_root); REL=$(rel_path "$FILE" "$ROOT"); ALLOW="$ROOT/.claude/zona-verde"

# Transcrições das sessões guardam as respostas do dono aos cartões. O agente nunca escreve ali.
if "$PY" "$(dirname "$0")/liberacao_cartao.py" protegido "$FILE" 2>/dev/null; then
  log_block "transcricao: $FILE"
  echo "BLOQUEADO: a pasta de transcrições (~/.claude/projects) guarda as respostas do dono aos cartões e não pode ser escrita pelo agente." >&2
  exit 2
fi
# Fora do repositório (memória, temporários) não é assunto deste hook.
case "$REL" in ../*) exit 0;; esac

# Zona verde: só com liberação por cartão.
case "$REL" in .claude/zona-verde)
  if MSG=$(printf '%s' "$INPUT" | "$PY" "$(dirname "$0")/liberacao_cartao.py" verificar "$REL" "$ROOT" 2>&1); then
    log_block "liberado-por-cartao: $REL"   # auditoria, não bloqueio
    exit 0
  fi
  log_block "liberacao-negada: $REL :: $MSG"
  echo "BLOQUEADO: $REL só é gravado pelo agente com liberação por cartão. $MSG" >&2
  exit 2 ;;
esac

# TRAVA: os controles do próprio agente. Nem por cartão. (napkin.md é nota do agente: livre)
case "$REL" in
  .claude/napkin.md|.claude/run/hash-inicial) ;;
  .claude/*|.githooks/*|scripts/scope-check.sh|scripts/faixa.sh|scripts/pode-mergear.sh)
    log_block "trava: $REL"
    echo "BLOQUEADO: '$REL' é controle do próprio agente (hooks, settings, portão de merge, faixa). Só o dono altera, pelo editor ou pelo GitHub. Entregue o diff proposto no relatório." >&2
    exit 2 ;;
esac

# VERMELHA: liberável por cartão via .claude/zona-verde.
case "$REL" in
  .github/*|.gitlab-ci*|.env*|*/.env*|*.env|*.pem|*.key|*secret*|*credential*)
    shopt -s globstar extglob nullglob
    if [ -f "$ALLOW" ]; then
      while IFS= read -r pat; do
        pat="${pat%%#*}"; pat="${pat//$'\r'/}"; pat="$(echo "$pat" | xargs)"; [ -z "$pat" ] && continue
        case "$pat" in */) pat="${pat}**";; esac
        # shellcheck disable=SC2053
        if [[ "$REL" == $pat ]]; then exit 0; fi
      done < "$ALLOW"
    fi
    log_block "vermelha: $REL"
    echo "BLOQUEADO: '$REL' é Zona Vermelha (CI, segredos, chaves). Peça liberação por cartão: LIBERAÇÃO-CARTÃO .claude/zona-verde sha256:<hash> com o caminho no conteúdo; depois grave a zona-verde com Write." >&2
    exit 2 ;;
esac

exit 0
