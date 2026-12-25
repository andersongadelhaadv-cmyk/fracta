# fractascan

Auditor de segurança + LGPD multi-agente para SaaS — **determinístico** (regra, não IA). Roda contra o staging (DAST: auth, IDOR, headers, CORS, race, Stripe…) **e** o repositório (SAST: dependências, secrets, stack, **LGPD/inventário**, docs) e gera um relatório A–F com **fixes copiáveis**.

## Uso

```bash
# qualquer site público, sem configuração: nota A–F, achados e correções
npx fractascan url https://example.com

# scan de um alvo do targets.yaml (aponte para STAGING, nunca prod)
npx fractascan scan --config ./targets.yaml --target meu-saas --depth full

# global:
npm i -g fractascan && fracta scan --config ./targets.yaml --target meu-saas
```

**Código de saída:** `0` só com veredito `passed`. Achado que reprova, veredito inconclusivo (alvo fora do ar, check com erro, nenhum check concluído) e erro de configuração saem `1`; `url` e `verify` sem endereço saem `2`. No `url`, use `--fail-on` para escolher o que reprova e `--json` para ler o resultado em script. Nome de agente ou severidade desconhecidos são erro. `verify` e `verify-csp` também saem `1` quando inconclusivos.

Requer Node 20+. Modelo de `targets.yaml` e docs completos no repositório.

- **No navegador ou por API, sem instalar:** https://fracta.pro · https://fracta.pro/docs/api
- **MCP (Claude Code/Cursor):** `fractascan-mcp`
- **Repositório / docs:** https://github.com/andersongadelhaadv-cmyk/fracta

> ⚠️ Nunca rode contra produção com dados reais — os agentes intrusivos testam auth e enumeram IDs. Use staging.

MIT © Anderson Gadelha
