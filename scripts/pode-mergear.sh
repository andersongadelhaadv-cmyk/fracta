#!/usr/bin/env bash
# pode-mergear.sh <número-do-PR> — portão de merge do agente (bloco da frota, §2).
# Chamado pelo guard-bash antes de qualquer merge pelo agente. Sai 0 só se:
#   1. o PR está aberto, não é rascunho, aponta para main/master e o GitHub diz que é mergeável;
#   2. todos os checks do último commit terminaram verdes (success, skipped ou neutral) e
#      há pelo menos um; nenhum status de commit em failure/error/pending;
#   3. faixa (scripts/faixa.sh sobre os arquivos do PR):
#      BAIXA: nada além disso;
#      MÉDIA: o corpo do PR tem a linha "Revisão independente: sem bloqueador";
#      ALTA:  a linha acima + a etiqueta `ok-dono` (o OK do dono: posta por ele, ou pelo agente com o
#             cartão dele), posta DEPOIS do último push. Push depois do OK = pedir um OK novo.
# Sem branch protection (plano gratuito, repo privado), esta é a trava mecânica do merge.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
PR="${1:-}"
case "$PR" in ''|*[!0-9]*) echo "uso: pode-mergear.sh <número-do-PR>"; exit 2;; esac
REPO=$(git remote get-url origin | sed -E 's#^.*github\.com[:/]##; s#^.*/git/##; s#\.git$##' | grep -oE '[^/]+/[^/]+$')
[ -z "$REPO" ] && { echo "NÃO: não consegui ler owner/repo do remoto origin."; exit 1; }
nao() { echo "NÃO MERGEAR PR #$PR: $1"; exit 1; }

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
# O GitHub calcula "mergeable" sob demanda: a primeira leitura costuma vir null.
for tentativa in 1 2 3 4; do
  gh api "repos/$REPO/pulls/$PR" > "$TMP/pr.json" 2>/dev/null || nao "não consegui ler o PR."
  read -r STATE DRAFT BASE MERGEABLE SHA < <(python3 -c '
import json,sys; p=json.load(open(sys.argv[1]))
print(p["state"], p["draft"], p["base"]["ref"], p.get("mergeable"), p["head"]["sha"])' "$TMP/pr.json")
  [ "$MERGEABLE" != None ] && break
  sleep 3
done
[ "$STATE" = open ] || nao "o PR não está aberto ($STATE)."
[ "$DRAFT" = False ] || nao "o PR é rascunho."
case "$BASE" in main|master) ;; *) nao "a base é '$BASE', não main/master.";; esac
[ "$MERGEABLE" = True ] || nao "o GitHub não diz que é mergeável (mergeable=$MERGEABLE): conflito ou ainda calculando."

gh api "repos/$REPO/commits/$SHA/check-runs?per_page=100" > "$TMP/checks.json" 2>/dev/null || nao "não consegui ler os checks."
gh api "repos/$REPO/commits/$SHA/status" > "$TMP/status.json" 2>/dev/null || nao "não consegui ler os status."
python3 - "$TMP/checks.json" "$TMP/status.json" <<'PY' || exit 1
import json, sys
runs = json.load(open(sys.argv[1])).get("check_runs", [])
# Cada evento (edited, labeled...) cria uma execução nova do mesmo check no mesmo commit, e a API
# devolve todas. Vale só a mais recente de cada nome (maior id); as antigas ficam de fora.
ultimo = {}
for r in runs:
    if r["name"] not in ultimo or r["id"] > ultimo[r["name"]]["id"]:
        ultimo[r["name"]] = r
runs = list(ultimo.values())
st = json.load(open(sys.argv[2]))
ruins = [f'{r["name"]}={r["status"]}/{r.get("conclusion")}' for r in runs
         if r["status"] != "completed" or r.get("conclusion") not in ("success", "skipped", "neutral")]
if not runs:
    print("NÃO MERGEAR: nenhum check rodou no último commit."); sys.exit(1)
if ruins:
    print("NÃO MERGEAR: checks não verdes: " + ", ".join(ruins)); sys.exit(1)
if not any(r["name"] == "faixa" for r in runs):
    print("NÃO MERGEAR: o check 'faixa' não rodou no último commit."); sys.exit(1)
if st.get("total_count", 0) and st.get("state") != "success":
    print(f'NÃO MERGEAR: status do commit = {st.get("state")}'); sys.exit(1)
PY

gh api "repos/$REPO/pulls/$PR/files?per_page=100" --jq '.[].filename' > "$TMP/files" 2>/dev/null || nao "não consegui ler os arquivos do PR."
[ "$(wc -l < "$TMP/files")" -ge 100 ] && nao "PR com 100+ arquivos: classifique à mão e peça o merge ao dono."
# Classifica com o faixa.sh e o .claude/faixa-alta da BASE (como o faixa.yml): o PR não reclassifica a si
# mesmo, e uma cópia local antiga não rebaixa a faixa.
git fetch -q origin "$BASE" 2>/dev/null || nao "não consegui buscar origin/$BASE."
git worktree add -q --detach "$TMP/base" "origin/$BASE" 2>/dev/null || nao "não consegui montar a base para classificar."
trap 'git worktree remove --force "$TMP/base" 2>/dev/null; rm -rf "$TMP"; git worktree prune' EXIT
if [ -f "$TMP/base/scripts/faixa.sh" ]; then
  FAIXA=$(cd "$TMP/base" && bash scripts/faixa.sh - < "$TMP/files" | sed -n 's/^FAIXA=//p')
else
  FAIXA=$(bash scripts/faixa.sh - < "$TMP/files" | sed -n 's/^FAIXA=//p')
fi
# A etiqueta faixa:alta, que a CI põe com o classificador da base, também sobe a faixa.
python3 -c 'import json,sys; sys.exit(0 if any(l["name"]=="faixa:alta" for l in json.load(open(sys.argv[1])).get("labels",[])) else 1)' "$TMP/pr.json" && FAIXA=ALTA
read -r REVISADO OKDONO < <(python3 -c '
import json,re,sys; p=json.load(open(sys.argv[1]))
body=p.get("body") or ""
rev=bool(re.search(r"(?im)^\W*Revis[aã]o independente\W*sem bloqueador\b", body))
ok=any(l["name"]=="ok-dono" for l in p.get("labels",[]))
print(rev, ok)' "$TMP/pr.json")

case "$FAIXA" in
  BAIXA) ;;
  MEDIA) [ "$REVISADO" = True ] || nao "faixa MÉDIA sem a linha 'Revisão independente: sem bloqueador' no corpo do PR." ;;
  ALTA)  [ "$REVISADO" = True ] || nao "faixa ALTA sem a linha 'Revisão independente: sem bloqueador' no corpo do PR."
         [ "$OKDONO" = True ] || nao "faixa ALTA sem a etiqueta ok-dono. Peça ao dono o OK por cartão (OK-DONO $REPO#$PR commit $SHA)."
         # ok-dono fresco: a etiqueta tem que ser posterior à primeira execução de check do commit atual
         # (o push). Horários do servidor do GitHub; o agente não escolhe nenhum dos dois.
         for pg in 1 2 3 4 5; do
           gh api "repos/$REPO/issues/$PR/events?per_page=100&page=$pg" > "$TMP/ev$pg.json" 2>/dev/null || nao "não consegui ler os eventos do PR."
         done
         FRESCO=$(python3 - "$TMP/checks.json" "$TMP"/ev?.json <<'PY'
import json, sys
runs = json.load(open(sys.argv[1])).get("check_runs", [])
push = min((r["started_at"] for r in runs if r.get("started_at")), default=None)
ev = [e for f in sys.argv[2:] for e in json.load(open(f))]
ok = [e["created_at"] for e in ev if e.get("event") == "labeled" and (e.get("label") or {}).get("name") == "ok-dono"]
print(bool(push and ok and max(ok) > push))
PY
)
         [ "$FRESCO" = True ] || nao "a etiqueta ok-dono é anterior ao último push (commit $SHA): o OK vale para o commit aprovado. Tire e ponha de novo, ou peça o OK por cartão para este commit." ;;
  *) nao "não consegui classificar a faixa." ;;
esac
echo "PODE MERGEAR PR #$PR: faixa $FAIXA, checks verdes, commit $SHA."
exit 0
