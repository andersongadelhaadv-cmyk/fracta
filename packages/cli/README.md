# fractascan

Auditor de segurança + LGPD multi-agente para SaaS — **determinístico** (regra, não IA). O comando `url` dá nota A–F a um site público. O `scan` testa o staging (DAST: auth, IDOR, headers, CORS, race, Stripe…) **e** o repositório (SAST: dependências, secrets, stack, **LGPD/inventário**, docs) e gera relatório em Markdown, JSON e SARIF com veredito e **correções propostas**; nada é aplicado sozinho.

## Uso

Os comandos abaixo valem a partir da versão 0.5.0.

```bash
# qualquer site público, sem configuração: nota A–F, achados e correções
npx fractascan url https://example.com

# cria um targets.yaml comentado para você preencher
npx fractascan init ./targets.yaml

# scan de um alvo do targets.yaml (aponte para STAGING, nunca prod)
npx fractascan scan --config ./targets.yaml --target meu-saas --depth full

# global:
npm i -g fractascan && fracta scan --config ./targets.yaml --target meu-saas
```

**Código de saída:** `0` só com veredito `passed`. Achado que reprova, veredito inconclusivo (alvo fora do ar, check com erro, nenhum check concluído) e erro de configuração saem `1`; `url`, `verify` e `verify-csp` sem endereço saem `2`. No `url`, use `--fail-on` para escolher o que reprova e `--json` para ler o resultado em script. Nome de agente ou severidade desconhecidos são erro. `verify` e `verify-csp` também saem `1` quando inconclusivos.

Requer Node 20+. Segredos no histórico git exigem o [gitleaks](https://github.com/gitleaks/gitleaks) instalado, e o SAST semântico exige o [semgrep](https://semgrep.dev/); sem eles, o relatório avisa que a checagem não rodou. `verify` e `verify-csp` usam o Chrome do sistema ou `npx playwright install chromium`. Docs completos no repositório.

- **No navegador ou por API, sem instalar:** https://fracta.pro · https://fracta.pro/docs/api
- **MCP (Claude Code/Cursor):** `fractascan-mcp`
- **Repositório / docs:** https://github.com/andersongadelhaadv-cmyk/fracta

> ⚠️ Nunca rode `scan` contra produção com dados reais: os agentes intrusivos testam auth e enumeram IDs. Use staging.

MIT © Anderson Gadelha
