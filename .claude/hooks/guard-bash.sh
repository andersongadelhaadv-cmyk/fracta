#!/usr/bin/env bash
# PreToolUse (Bash) — v2 (03/12/2026, bloco da frota v4). Exit 2 = bloqueia.
# Bloqueia: destrutivo, produção, segredo, push em branch principal, dependência nova, escrita por
# shell nos controles do agente, a etiqueta ok-dono e merge sem passar no scripts/pode-mergear.sh.
# Libera: escrita comum por shell, npm ci / npm install sem pacote, prisma generate, commit, push de branch.
set -uo pipefail
. "$(dirname "$0")/_lib.sh"
INPUT=$(cat)
CMD=$(json_get tool_input.command); [ -z "$CMD" ] && exit 0
block() { log_block "bash: $1 :: $CMD"; echo "BLOQUEADO ($1): $2" >&2; exit 2; }

# 0) Variáveis e configurações de bypass são exclusivas do humano
echo "$CMD" | grep -Eq '(PROTOCOLO_HUMANO=|ALLOW_TEST_EDIT=|STRICT_DIFF_SIZE=|core\.hooksPath\s+[^ |;&]|--unset[^|]*hooksPath|hooksPath=)' \
  && block bypass "variável/config de bypass é exclusiva do humano."

# 0.1) Transcrições (respostas do dono aos cartões) e registro de uso das liberações
echo "$CMD" | grep -Eiq '\.claude[\\/]+proj|[\\/]projects[\\/][^ ]*\.jsonl|liberacoes-cartao-usadas' \
  && ! echo "$CMD" | grep -Eiq '\.claude[\\/]+projects[\\/][^ |;&]*[\\/]memory([\\/]|\b)' \
  && block transcricao "a pasta de transcrições guarda as respostas do dono aos cartões; o agente não mexe nela por shell."

# 0.2) A etiqueta ok-dono é o OK do dono. O agente só a PÕE, e só depois do cartão do dono nesta sessão
#      (linha "OK-DONO <dono/repo>#<N> commit <sha>", resposta "Aprovo o merge"; liberacao_cartao.py
#      okdono), no commit ATUAL do PR, num comando sozinho, no repositório desta pasta. Tirar: só o dono.
#      (Decisão do dono por cartão, 03/12/2026.)
# Etiqueta vinda de arquivo (--input) no endpoint de etiquetas: o conteúdo não aparece aqui, então não passa.
echo "$CMD" | grep -Eiq '/labels' && echo "$CMD" | grep -Eiq '(--input|(^|[[:space:]])--?i[[:space:]=])' \
  && block ok-dono "etiqueta por --input não passa pelo guard. Use -f \"labels[]=<nome>\"."
if echo "$CMD" | grep -Eiq 'ok.?dono' && echo "$CMD" | grep -Eiq '(label|(^|[[:space:]])-l([[:space:]=]|$))'; then
  OK_RE='^[[:space:]]*gh api -X POST repos/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/([0-9]+)/labels -f "?labels\[\]=ok-dono"?[[:space:]]*$'
  [[ "$CMD" =~ $OK_RE ]] || block ok-dono "o agente só põe o ok-dono num comando sozinho: gh api -X POST repos/<dono>/<repo>/issues/<N>/labels -f \"labels[]=ok-dono\", e só com o cartão do dono. Tirar a etiqueta é só do dono."
  REPO_OK=${BASH_REMATCH[1]}; PR_OK=${BASH_REMATCH[2]}
  ESTE=$(git -C "$(repo_root)" remote get-url origin 2>/dev/null | sed -E 's#\.git$##' | grep -oE '[^/:]+/[^/]+$' | tr 'A-Z' 'a-z')
  [ "$(echo "$REPO_OK" | tr 'A-Z' 'a-z')" = "$ESTE" ] || block ok-dono "o ok-dono tem de ser no repositório desta pasta ($ESTE)."
  SHA_PR=$(gh api "repos/${REPO_OK}/pulls/${PR_OK}" --jq .head.sha 2>/dev/null)
  echo "$SHA_PR" | grep -Eqx '[0-9a-f]{40}' || block ok-dono "não consegui ler o commit atual do PR #${PR_OK}."
  MSG=$(printf '%s' "$INPUT" | "$PY" "$(dirname "$0")/liberacao_cartao.py" okdono "$REPO_OK" "$PR_OK" "$SHA_PR" 2>&1) \
    || block ok-dono "$MSG -- Peça ao dono um cartão com a linha OK-DONO ${REPO_OK}#${PR_OK} commit ${SHA_PR} e a opção \"Aprovo o merge\"."
  log_block "ok-dono-por-cartao: ${REPO_OK}#${PR_OK} ${SHA_PR}"   # auditoria, não bloqueio
fi

# 0.3) Merge: só pelo portão. Auto-merge e merge local em branch principal ficam fora.
if echo "$CMD" | grep -Eq 'pulls/[0-9]+/(ccr/)?auto_merge|\bgh pr merge\b|--auto\b'; then
  block merge "auto-merge e 'gh pr merge' não passam pelo portão. Use: gh api -X PUT repos/<dono>/<repo>/pulls/<N>/merge"
fi
PRS=$(echo "$CMD" | grep -oE 'pulls/[0-9]+/merge\b' | grep -oE '[0-9]+' | sort -u)
if [ -n "$PRS" ]; then
  [ "$(echo "$PRS" | wc -l)" -gt 1 ] && block merge "um PR por vez."
  ALVO=$(echo "$CMD" | grep -oE 'repos/[^/[:space:]]+/[^/[:space:]]+/pulls/[0-9]+/merge' | head -1 | cut -d/ -f2-3 | tr 'A-Z' 'a-z')
  ESTE=$(git -C "$(repo_root)" remote get-url origin 2>/dev/null | sed -E 's#\.git$##' | grep -oE '[^/:]+/[^/]+$' | tr 'A-Z' 'a-z')
  [ -n "$ALVO" ] && [ "$ALVO" = "$ESTE" ] || block merge "o merge tem de ser do repositório desta pasta ($ESTE), em repos/<dono>/<repo>/pulls/<N>/merge."
  echo "$CMD" | grep -Eq '(;|&&|\|\||\||`|\$\(|git push)' || [ "$(printf '%s' "$CMD" | wc -l)" -gt 0 ] \
    && block merge "o merge vai num comando sozinho (sem ;, &&, |, push ou várias linhas)."
  # o portão que vale é o da BASE do PR, não o da pasta local: um PR que altere o próprio pode-mergear.sh
  # não se aprova com a versão dele.
  BASE_PR=$(gh api "repos/${ALVO}/pulls/${PRS}" --jq .base.ref 2>/dev/null)
  # Só branch principal: uma base qualquer traria um portão que o próprio agente escreveu, e o PR pode
  # ter a base trocada para main entre esta checagem e o merge.
  case "$BASE_PR" in main|master|develop) ;; *) block merge "a base do PR #${PRS} é '${BASE_PR}', não main/master/develop.";; esac
  git -C "$(repo_root)" fetch -q origin "$BASE_PR" 2>/dev/null || block merge "não consegui buscar origin/${BASE_PR}."
  PORTAO=$(mktemp)
  git -C "$(repo_root)" show "origin/${BASE_PR}:scripts/pode-mergear.sh" > "$PORTAO" 2>/dev/null \
    || { rm -f "$PORTAO"; block merge "a base ${BASE_PR} não tem scripts/pode-mergear.sh."; }
  OUT=$(cd "$(repo_root)" && bash "$PORTAO" "$PRS" 2>&1); RC=$?; rm -f "$PORTAO"
  [ $RC -eq 0 ] || block merge "$OUT"
  SHA_OK=$(echo "$OUT" | grep -oE 'commit [0-9a-f]{40}' | cut -d' ' -f2)
  echo "$CMD" | grep -Eq "(-f|-F|--field|--raw-field)[ =]sha=${SHA_OK}\b" \
    || block merge "aprovado só o commit ${SHA_OK}. Inclua -f sha=${SHA_OK} no comando de merge (se o PR mudou depois, o GitHub recusa)."
  log_block "merge-liberado: PR #$PRS"   # auditoria, não bloqueio
fi

# 0.9) Push com opções antes do subcomando (git -C <dir> push, git -c k=v push, git --git-dir=... push, "git  push"):
#      as regras de push abaixo procuram "git push" literal e olham a branch desta pasta, então esse formato
#      escaparia delas. Push só como "git push", de dentro da pasta do repositório.
printf '%s\n' "$CMD" | grep -Eq '\bgit([[:space:]]+-[^[:space:]]+([[:space:]]+("[^"]*"|'"'"'[^'"'"']*'"'"'|[^-[:space:]][^[:space:]]*))?)+[[:space:]]+push\b|\bgit([[:space:]]{2,}|[[:space:]]*	[[:space:]]*)push\b' \
  && block push "push com opções antes do subcomando (git -C, -c, --git-dir...) ou com espaço extra não passa: entre na pasta (cd) e use git push."
printf '%s\n' "$CMD" | grep -Eq '\bGIT_(DIR|WORK_TREE|INDEX_FILE)=' && printf '%s\n' "$CMD" | grep -Eq '\bgit\b[^|;&]*\bpush\b' \
  && block push "push com GIT_DIR/GIT_WORK_TREE não passa: entre na pasta (cd) e use git push."

# 1) Push em branch principal
if echo "$CMD" | grep -Eq '\bgit push\b'; then
  echo "$CMD" | grep -Eq 'git push\b[^|;&]*(\s|:|\+|refs/heads/)(main|master|dev|develop)(\s|$|;|&|\|)' \
    && block push "push direto em main/master/dev/develop. Trabalhe numa branch e abra PR."
  echo "$CMD" | grep -Eq 'git push\b([^|;&]*[[:space:]])?vps([[:space:]]|$|;|&|\|)' \
    && block push "o remoto vps está aposentado: deploy é merge → Actions → GHCR → VPS."
  case "$(git -C "$(repo_root)" branch --show-current 2>/dev/null)" in main|master|dev|develop)
    block push "a branch atual é principal. Crie uma branch (git switch -c <nome>) antes de dar push." ;;
  esac
fi

# 2) Destrutivo / irreversível / desativa controles
echo "$CMD" | grep -Eiq '(\brm -rf?\b|\brm -fr\b|git (push[^|;&]*(--force|-f\b)|reset --hard|clean\b|checkout (--|\.)|restore \.|branch -D|stash)|drop (table|database|schema)|truncate\b|flushall|flushdb|--no-verify|\bchmod\b|\bchown\b|systemctl|service [a-z-]+ (restart|stop)|\bpm2\b|docker (rm|kill|stop|restart|system prune|compose (down|restart))|kubectl|migrate:(reset|fresh)|prisma migrate (reset|deploy)|alembic downgrade|curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh|\bmkfs\b|\bdd if=)' \
  && block destrutivo "comando destrutivo/irreversível ou que desativa controles. Peça autorização ao dono por cartão, com o comando literal."

# 3) Acesso a produção / rede / banco
echo "$CMD" | grep -Eiq '(^|[|;&]\s*|\$\(\s*|`\s*|\bsudo\s+|\bexec\s+)(ssh|scp|rsync [^|]*@|psql|mysql|mongosh?|redis-cli|prisma studio|sqlite3 [^|]*prod)\b' \
  && block producao "acesso a servidor/banco. Só o dono executa; entregue o comando exato e o impacto."

# 4) Dependência nova e migração (instalar pelo lockfile e prisma generate são livres)
echo "$CMD" | grep -Eiq '(\b(npm|pnpm|yarn) (add|up|update|upgrade|remove|uninstall|rm)\b|\b(npm|pnpm) (install|i)\b[^;&|]*[[:space:]][^-;&|[:space:]]|\bpip3? install\b|\bpoetry (add|install)\b|\bnpx --?y(es)?\b|prisma migrate|alembic upgrade|\bmake (reset|migrate)|docker compose up)' \
  && block dependencia "dependência nova ou migração é faixa ALTA e pede cartão do dono. Instalar pelo lockfile (npm ci, npm install sem pacote) é livre."

# 5) Escrita por shell nos controles do agente, na CI ou em segredos
CMD_SEM_STR=$("$PY" -c 'import re,sys; s=sys.argv[1]; s=re.sub(r"[0-9]*>{1,2}\s*(/dev/null\b|&[0-9])","",s)
s=re.sub(r"(-m|--message|--body|--title|-f\s+(body|title)=|-F\s+(body|title)=)\s*(\x27[^\x27]*\x27|\"[^\"]*\")","MSG",s)
print(s.replace("=>","").replace("->",""))' "$CMD" 2>/dev/null || echo "$CMD")
if echo "$CMD_SEM_STR" | grep -Eq '(\bsed -i\b|\bperl -p?i\b|>{1,2}|\btee\b|\bmv\b|\bcp\b|\btouch\b|\bmkdir\b|\bln\b|\brm\b|\btruncate\b|\binstall\b|open\(|write_?(text|file|bytes)|writeFile)' \
   && echo "$CMD_SEM_STR" | grep -Eq "(^|[[:space:]'\"=<>:])(\./)?(\.claude/|\.githooks|\.github/|\.env\b|scripts/(scope-check|faixa|pode-mergear)\.sh)"; then
  block escrita-protegida "escrita por shell em controle do agente, CI ou segredo. Use Edit/Write (passam pelo guard de zona)."
fi

# 6) Leitura de segredos (.claude/protocolo.env não é segredo)
CMD_SEM_PROTO=${CMD//protocolo.env/protocolo_cfg}
echo "$CMD_SEM_PROTO" | grep -Eq '^\s*grep -c [A-Za-z_][A-Za-z0-9_]* \.env[.a-z]*\s*$' && exit 0
echo "$CMD_SEM_PROTO" | grep -Eiq '((cat|less|more|head|tail|grep|rg|bat|strings|base64|xxd|vim?|nano)\b[^|]*(\.env\b|\.pem|\.key|credentials|secrets?/|id_rsa|id_ed25519)|\bprintenv\b|^\s*env\s*$|\bexport -p\b|docker inspect|ps aux|history)' \
  && block secret "leitura de segredo/variáveis de ambiente. Para saber se uma variável existe use: grep -c NOME .env"

exit 0
