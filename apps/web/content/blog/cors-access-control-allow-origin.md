---
title: "CORS com credenciais: por que o * falha e o que usar no lugar"
seoTitle: "CORS com credenciais: por que o * falha"
description: "Access-Control-Allow-Origin: * não funciona com cookies, e o conserto errado vaza dados. Entenda o que o navegador bloqueia e como usar uma allowlist."
slug: "cors-access-control-allow-origin"
date: "2026-06-30"
updated: "2026-12-25"
author: "Anderson Gadelha"
tags: ["cors", "api", "security headers"]
keyword: "cors access-control-allow-origin"
---

Quase todo dev já bateu de frente com um erro de CORS no console e resolveu da forma mais rápida que o Stack Overflow ofereceu: jogou um `Access-Control-Allow-Origin: *` na API e seguiu a vida. O erro sumiu. Aí a API passou a usar cookie de sessão, o erro voltou, e o segundo "conserto" — devolver qualquer `Origin` que chegar, com credenciais liberadas — autorizou qualquer site do mundo a ler as respostas em nome dos seus usuários logados. É nesse segundo passo que mora o vazamento.

CORS é uma das configurações de segurança mais incompreendidas justamente porque ela aparece como um obstáculo no desenvolvimento — algo que "atrapalha" e que você quer calar. Mas o CORS não é o inimigo: ele é o mecanismo que decide **quem pode ler as respostas da sua API a partir do navegador de outra pessoa**. Configurá-lo para aceitar qualquer origem com credenciais é abrir a porta que a same-origin policy existia para fechar.

## O que CORS é — e o que não é

Primeiro, o que **não** é: CORS não é firewall, não é autenticação e não impede ninguém de chamar sua API com `curl` ou Postman. Ele não protege o servidor.

O que ele é: o **Cross-Origin Resource Sharing** é a forma de um servidor **relaxar** a *same-origin policy* do navegador. Por padrão, o JavaScript rodando em `site-a.com` não consegue ler a resposta de uma requisição feita para `api.site-b.com` — o navegador busca, mas esconde a resposta do script. O CORS é o servidor de `api.site-b.com` dizendo ao navegador "pode deixar `site-a.com` ler isto aqui". Ou seja: **CORS afrouxa uma proteção que já existe**. Quanto mais você afrouxa, mais sites podem ler suas respostas no contexto autenticado do usuário.

## Como o fluxo funciona

Para requisições "simples" (GET/POST básicos), o navegador manda a requisição com um header `Origin: https://site-a.com` e olha a resposta: se vier um `Access-Control-Allow-Origin` que combina, libera o script a ler; senão, bloqueia.

Para requisições "não simples" (com `Authorization`, `Content-Type: application/json`, métodos como PUT/DELETE), o navegador faz antes um **preflight**: um `OPTIONS` perguntando "posso fazer essa requisição?". O servidor responde com `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`. Só se o preflight aprovar a requisição real acontece.

A peça crítica de segurança aparece quando entram **credenciais** (cookies, ou `fetch` com `credentials: 'include'`). É aí que a configuração errada vira vazamento.

## O que o `*` libera — e o que ele não libera

`Access-Control-Allow-Origin: *` significa "qualquer origem pode ler minhas respostas, **desde que a requisição vá sem credenciais**". A segunda metade costuma ser esquecida, e muito texto por aí erra nela.

Cenário concreto: `GET /me` devolve os dados do usuário autenticado por cookie, e a resposta traz `Access-Control-Allow-Origin: *`. Um site malicioso tem duas opções, e nenhuma lê os dados da vítima:

- **`fetch(url)`**, o padrão: entre origens diferentes, o navegador não anexa cookies. A API responde como se ninguém estivesse logado.
- **`fetch(url, { credentials: 'include' })`**: o navegador pode até enviar o cookie, mas, ao ver o `*`, **não entrega a resposta ao script**. A [especificação do Fetch](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials) proíbe o curinga quando há credenciais, mesmo que o servidor também mande `Access-Control-Allow-Credentials: true`.

Então o `*` é inofensivo? Não em todo lugar. Ele expõe o que a API entrega **sem cookie**:

- **Dados que não deveriam ser públicos, mas não pedem login.** O `*` não cria essa falha, só a deixa mais fácil de explorar a partir do navegador.
- **APIs protegidas só pela rede.** Um serviço interno, liberado por IP ou VPN, com `*` pode ser lido por um site externo aberto no computador de quem está dentro da rede. Navegadores vêm restringindo esse acesso, mas não conte com isso.

E bloquear a *leitura* não é bloquear o *envio*: requisições simples chegam ao servidor de qualquer forma. Contra ações disparadas por outro site, a defesa é [cookie com SameSite](/blog/cookies-secure-httponly-samesite) e token anti-CSRF, não CORS.

O perigo de verdade é a "solução" que os devs inventam para contornar a proibição do curinga:

## O anti-padrão real: refletir o Origin sem validar

Como `*` não funciona com credenciais, muita gente faz o servidor **ecoar de volta** o header `Origin` recebido:

```js
// PERIGOSO — reflete qualquer origem
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin)   // ⚠️
  res.setHeader('Access-Control-Allow-Credentials', 'true')          // ⚠️
  next()
})
```

Isso parece resolver: cada site recebe seu próprio `Allow-Origin` e as credenciais passam. Mas o efeito é **pior que o `*`**: agora **qualquer** origem é refletida e aprovada **com credenciais**. O site malicioso manda `Origin: https://malicioso.com`, o servidor devolve `Access-Control-Allow-Origin: https://malicioso.com` + `Allow-Credentials: true`, e o ataque que a spec tentou impedir volta a funcionar — com cookies. Refletir o Origin sem checar contra uma allowlist é o equivalente a `*` com credenciais, feito à mão.

## Como acertar: allowlist explícita

A configuração correta valida o `Origin` recebido contra uma **lista fechada** de origens confiáveis e só então responde:

```js
// Express + cors: allowlist explícita
import cors from 'cors'

const allowlist = ['https://app.seusaas.com', 'https://www.seusaas.com']

app.use(cors({
  origin(origin, callback) {
    // origin undefined = same-origin / curl: libere se quiser
    if (!origin || allowlist.includes(origin)) return callback(null, true)
    return callback(new Error('Origin não permitida'))
  },
  credentials: true,
}))
```

Manualmente, o mesmo princípio:

```js
const ALLOW = new Set(['https://app.seusaas.com'])
app.use((req, res, next) => {
  const origin = req.headers.origin
  if (origin && ALLOW.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin)
    res.setHeader('Access-Control-Allow-Credentials', 'true')
    res.setHeader('Vary', 'Origin')   // não deixe o cache servir o Allow-Origin errado
  }
  next()
})
```

Dois detalhes que faltam na maioria das implementações:

- **`Vary: Origin`** — quando você devolve um `Allow-Origin` diferente por origem, precisa dizer aos caches (CDN, navegador) que a resposta varia conforme o `Origin`. Sem isso, um cache pode servir a resposta com o `Allow-Origin` de outra origem.
- **Cuidado com `null`** — a origem `null` aparece em sandboxes de iframe, arquivos locais e alguns redirects. Nunca a inclua na allowlist; tratá-la como confiável reabre a porta.

## Qual `Access-Control-Allow-Origin` usar em cada cenário

| Cenário | Resposta correta |
| --- | --- |
| API pública, **sem** cookie/credencial | `Access-Control-Allow-Origin: *` é aceitável |
| API com sessão/cookie (dados do usuário) | Allowlist de origens + `Allow-Credentials: true` + `Vary: Origin` |
| SPA própria consumindo a própria API | Allowlist com o domínio do app (não `*`) |
| Reflexo automático do `Origin` recebido | **Nunca** — equivale a `*` com credenciais |
| Origem `null` | Nunca autorizar |

## Como inspecionar o seu CORS

Simule uma origem qualquer e veja como o servidor responde:

```bash
curl -sI https://api.seusaas.com/me -H 'Origin: https://malicioso.com' | grep -i access-control
```

Se a resposta refletir `Access-Control-Allow-Origin: https://malicioso.com` junto de `Access-Control-Allow-Credentials: true`, você tem um CORS perigoso. Se vier `*` junto de `Allow-Credentials: true`, o navegador recusa a leitura com credenciais: não vaza, mas é sinal de configuração feita no escuro. O ideal é não ver nenhum `Allow-Origin` para uma origem que não está na sua lista.

Para um diagnóstico rápido e sem cadastro da configuração de CORS e dos demais security headers do seu site, rode o **[Fracta](https://fracta.pro)** — scanner web passivo grátis. Ele examina os headers que o seu domínio entrega, sinaliza CORS permissivo e o que mais estiver fraco, e devolve uma nota A–F na hora, com detecção determinística (regra, não palpite de IA).

**[Cheque seu CORS grátis em fracta.pro](https://fracta.pro)** e descubra, em segundos, se a sua API está dizendo "sim" para sites que deveria recusar.
