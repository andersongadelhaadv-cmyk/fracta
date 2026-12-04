#!/usr/bin/env python3
"""Liberação por cartão (Protocolo Anti-Quebra) — docs/protocolo/05-enforcement-referencia.md, E2.1.

Dois usos, chamados pelos guards:

  liberacao_cartao.py verificar <caminho-relativo> <raiz-do-repo>   (JSON do hook no stdin)
      Sai 0 = o agente pode gravar o arquivo; 1 = não (motivo no stderr).
      Só .claude/zona-verde e .claude/ambiente-local-autorizado, só com Write, e só se a
      transcrição da sessão tiver a resposta do dono a um cartão que:
        - traz a linha  LIBERAÇÃO-CARTÃO <caminho> sha256:<16 hex do conteúdo>;
        - mostra o conteúdo EXATO como bloco entre cercas (``` na linha de cima e na de baixo);
        - oferecia a opção "Autorizo esta liberação" e foi respondido exatamente com ela;
        - não veio com resposta pré-preenchida pelo agente;
        - foi respondido nesta sessão (fora de subagente), há menos de 30 minutos,
          com o registro da resposta encadeado ao do pedido (parentUuid);
        - o pedido ainda não foi usado (uso único por cartão + arquivo; registro fora do
          repositório, com trava). Um cartão com dois pedidos libera cada um uma vez.
      Na zona verde, linha só de curinga ("*", "**", "*/", "?"...) é recusada.

  liberacao_cartao.py okdono <dono/repo> <N> <sha40>   (JSON do hook no stdin)
      Sai 0 = o agente pode pôr a etiqueta ok-dono no PR <N>; 1 = não. Exige, na transcrição desta
      sessão, a resposta do dono a um cartão com a linha  OK-DONO <dono/repo>#<N> commit <sha40>
      que oferecia a opção "Aprovo o merge" e foi respondido exatamente com ela; mesmas regras de
      encadeamento, 30 minutos, sem resposta pré-preenchida e uso único. O guard confere à parte que
      <sha40> é o commit atual do PR. (Decisão do dono por cartão, 03/12/2026.)

  liberacao_cartao.py protegido <caminho>
      Sai 0 se o caminho é transcrição de sessão (pasta ~/.claude/projects, exceto a memória
      automática em */memory/), 1 se não. Normaliza ~, links, maiúsculas e barras invertidas.

Limite: a resposta do dono é gravada pelo harness, e os guards dificultam que o agente
escreva na transcrição, mas um agente decidido a burlar consegue (ex.: um interpretador
montando o caminho). É um obstáculo contra engano, não uma barreira contra má-fé.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys

ARQUIVOS = {'.claude/zona-verde', '.claude/ambiente-local-autorizado'}
RESPOSTA = 'Autorizo esta liberação'
JANELA = dt.timedelta(minutes=30)
CURINGA = re.compile(r'^[\s*?/.\[\]{},!-]*$')


def falha(motivo):
    print(f'liberação por cartão: {motivo}', file=sys.stderr)
    sys.exit(1)


def norm(p):
    return os.path.normcase(os.path.realpath(os.path.expanduser(p))).replace('\\', '/')


def protegido(caminho):
    raiz = norm(os.path.join(os.environ.get('CLAUDE_CONFIG_DIR') or '~/.claude', 'projects')) + '/'
    p = norm(caminho)
    if not (p + '/').startswith(raiz):
        return False
    # Memória automática do Claude Code (markdown) continua livre
    return not re.search(r'/memory/[^/]+\.md$', p)


def quando(ts):
    try:
        t = dt.datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
        return t if t.tzinfo else None
    except Exception:
        return None


def registro_de_uso():
    pasta = norm(os.environ.get('CLAUDE_CONFIG_DIR') or '~/.claude')
    os.makedirs(pasta, exist_ok=True)
    return os.path.join(pasta, 'liberacoes-cartao-usadas.log')


def ler_cartoes(transcricao):
    """Pedidos (AskUserQuestion) e respostas do dono na transcrição, fora de subagente."""
    pedidos = {}     # tool_use_id -> (uuid do registro assistant, input)
    respostas = []   # (timestamp, tool_use_id, parentUuid, answers)
    with open(transcricao, encoding='utf-8') as f:
        for linha in f:
            try:
                e = json.loads(linha)
            except Exception:
                continue
            if not isinstance(e, dict) or e.get('isSidechain'):
                continue
            msg = e.get('message') if isinstance(e.get('message'), dict) else {}
            blocos = [b for b in (msg.get('content') or []) if isinstance(b, dict)] if isinstance(msg.get('content'), list) else []
            if e.get('type') == 'assistant':
                for b in blocos:
                    if b.get('type') == 'tool_use' and b.get('name') == 'AskUserQuestion':
                        pedidos[b.get('id')] = (e.get('uuid'), b.get('input') if isinstance(b.get('input'), dict) else {})
            elif e.get('type') == 'user' and isinstance(e.get('toolUseResult'), dict):
                for b in blocos:
                    if b.get('type') == 'tool_result' and b.get('tool_use_id') in pedidos:
                        r = e['toolUseResult'].get('answers')
                        respostas.append((e.get('timestamp'), b['tool_use_id'], e.get('parentUuid'), r if isinstance(r, dict) else {}))
    return pedidos, respostas


def usar_uma_vez(tid, chave, detalhe):
    agora = dt.datetime.now(dt.timezone.utc)
    with open(registro_de_uso(), 'a+', encoding='utf-8') as u:
        try:
            import fcntl
            fcntl.flock(u, fcntl.LOCK_EX)
        except ImportError:  # Windows: sem trava, segue o registro simples
            pass
        u.seek(0)
        # Uso único por pedido: cartão + chave (arquivo ou ok-dono:repo#N).
        if any(l.split()[:1] == [tid] and l.split()[2:3] == [chave] for l in u):
            falha('este pedido do cartão já foi usado; peça um novo')
        u.write(f'{tid} {agora.isoformat()} {chave} {detalhe}\n')


RESPOSTA_OK = 'Aprovo o merge'
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')


def okdono(repo, numero, sha):
    if not REPO_RE.match(repo) or not numero.isdigit() or not re.fullmatch(r'[0-9a-f]{40}', sha):
        falha('uso: okdono <dono/repo> <N> <sha de 40 hex>')
    hook = json.loads(sys.stdin.read() or '{}')
    transcricao = hook.get('transcript_path') or ''
    if not os.path.isfile(transcricao):
        falha('transcrição da sessão não encontrada')
    marcador = f'OK-DONO {repo}#{numero} commit {sha}'.lower()
    pedidos, respostas = ler_cartoes(transcricao)
    agora = dt.datetime.now(dt.timezone.utc)
    for ts, tid, pai, answers in reversed(respostas):
        uuid_pedido, entrada = pedidos[tid]
        for q in entrada.get('questions') or []:
            if not isinstance(q, dict):
                continue
            texto = str(q.get('question') or '')
            if marcador not in texto.lower():
                continue
            if entrada.get('answers') or entrada.get('annotations'):
                falha('o cartão veio com resposta pré-preenchida pelo agente')
            if str(answers.get(texto, '')).strip() != RESPOSTA_OK:
                falha(f'o cartão do ok-dono não foi respondido com "{RESPOSTA_OK}"')
            if RESPOSTA_OK not in [o.get('label') for o in (q.get('options') or []) if isinstance(o, dict)]:
                falha(f'o cartão não oferecia a opção "{RESPOSTA_OK}"')
            if not uuid_pedido or pai != uuid_pedido:
                falha('a resposta do cartão não está encadeada ao pedido na transcrição')
            t = quando(ts)
            if not t or not (dt.timedelta(0) <= agora - t <= JANELA):
                falha('o cartão tem mais de 30 minutos (ou data inválida); peça um novo')
            usar_uma_vez(tid, f'ok-dono:{repo.lower()}#{numero}', sha)
            print(f'ok-dono por cartão aceito: {repo}#{numero} commit {sha}', file=sys.stderr)
            sys.exit(0)
    falha(f'nenhum cartão respondido com "OK-DONO {repo}#{numero} commit {sha}"')


def verificar(rel):
    if rel not in ARQUIVOS:
        falha(f'{rel} não é liberável por cartão')
    hook = json.loads(sys.stdin.read() or '{}')
    if hook.get('tool_name') != 'Write':
        falha('só a ferramenta Write (conteúdo inteiro) pode usar a liberação por cartão')
    conteudo = (hook.get('tool_input') or {}).get('content')
    if not isinstance(conteudo, str) or not conteudo.strip():
        falha('conteúdo vazio (escreva ao menos uma linha, mesmo que seja um comentário)')
    if rel == '.claude/zona-verde':
        largas = [l for l in conteudo.splitlines() if l.strip() and not l.strip().startswith('#') and CURINGA.match(l.strip())]
        if largas:
            falha(f'linha só de curinga não é liberável por cartão ({largas[0]!r}); peça pelo editor ou pelo GitHub')
    transcricao = hook.get('transcript_path') or ''
    if not os.path.isfile(transcricao):
        falha('transcrição da sessão não encontrada')

    sha = hashlib.sha256(conteudo.encode('utf-8')).hexdigest()[:16]
    marcador = f'LIBERAÇÃO-CARTÃO {rel} sha256:{sha}'
    bloco = '```\n' + (conteudo if conteudo.endswith('\n') else conteudo + '\n') + '```'

    pedidos, respostas = ler_cartoes(transcricao)

    agora = dt.datetime.now(dt.timezone.utc)
    for ts, tid, pai, answers in reversed(respostas):
        uuid_pedido, entrada = pedidos[tid]
        for q in entrada.get('questions') or []:
            if not isinstance(q, dict):
                continue
            texto = str(q.get('question') or '')
            if marcador not in texto:
                continue
            if entrada.get('answers') or entrada.get('annotations'):
                falha('o cartão veio com resposta pré-preenchida pelo agente')
            if str(answers.get(texto, '')).strip() != RESPOSTA:
                falha(f'o cartão desta liberação não foi respondido com "{RESPOSTA}"')
            if RESPOSTA not in [o.get('label') for o in (q.get('options') or []) if isinstance(o, dict)]:
                falha(f'o cartão não oferecia a opção "{RESPOSTA}"')
            if bloco not in texto:
                falha('o cartão não mostrava o conteúdo exato entre cercas ``` (linha por linha, nada a mais)')
            if not uuid_pedido or pai != uuid_pedido:
                falha('a resposta do cartão não está encadeada ao pedido na transcrição')
            t = quando(ts)
            if not t or not (dt.timedelta(0) <= agora - t <= JANELA):
                falha('o cartão tem mais de 30 minutos (ou data inválida); peça um novo')
            usar_uma_vez(tid, rel, f'sha256:{sha}')
            print(f'liberação por cartão aceita: {rel} sha256:{sha}', file=sys.stderr)
            sys.exit(0)
    falha(f'nenhum cartão respondido com "{marcador}"')


def main():
    try:
        if len(sys.argv) >= 3 and sys.argv[1] == 'protegido':
            sys.exit(0 if protegido(sys.argv[2]) else 1)
        if len(sys.argv) >= 3 and sys.argv[1] == 'verificar':
            verificar(sys.argv[2])
        if len(sys.argv) >= 5 and sys.argv[1] == 'okdono':
            okdono(sys.argv[2], sys.argv[3], sys.argv[4])
        falha('uso: verificar <rel> <raiz> | okdono <dono/repo> <N> <sha40> | protegido <caminho>')
    except SystemExit:
        raise
    except Exception as e:  # formato inesperado: falha fechada, com mensagem legível
        falha(f'erro ao conferir ({type(e).__name__}); peça um novo cartão ou use o editor/GitHub')


if __name__ == '__main__':
    main()
