# fractascan-mcp

Servidor **MCP** (Model Context Protocol) do [Fracta](https://github.com/andersongadelhaadv-cmyk/fracta) — expõe o scanner de segurança + LGPD como ferramentas para o Claude Code, Cursor ou qualquer cliente MCP.

## Config (1 linha)

```json
{
  "mcpServers": {
    "fracta": { "command": "npx", "args": ["-y", "fractascan-mcp"] }
  }
}
```

Requer Node 20+. Esta página descreve a versão 0.5.0 em diante.

## Ferramentas

- **`passive_scan <url>`** — scan passivo de qualquer URL, zero setup (headers, TLS, cookies, **LGPD** — lê a política, **DNS/e-mail**, **CSP**). Nota A–F.
- **`scan_repo [path]`** — auditoria SAST do repositório local (deps, secrets, stack, **LGPD/inventário/ROPA**, docs). "Audite o código que estou escrevendo, agora." Segredos no histórico git exigem o gitleaks instalado, e o SAST semântico, o semgrep; sem eles, a resposta avisa.
- **`scan_target`** / `test_auth` / `test_idor` / `check_headers` — scan completo/escopado de um alvo do `targets.yaml`.
- **`verify_consent <url>`** / `verify_csp <url>` — abrem a página num navegador e conferem consentimento/rastreadores e a cobertura real da CSP. Usam o Chrome do sistema ou `npx playwright install chromium`.
- **`audit_docs [repoPath]`** — audita os arquivos `.md` do repositório.
- **`get_findings`** / `generate_report` — findings e relatório (Markdown, JSON ou SARIF) do último scan da sessão.

As respostas citam os checks que **não** rodaram, e falha de ferramenta vem com `isError: true`. `check_headers` com URL direta só alcança host público; para testar `localhost` ou alvo interno, declare-o no `targets.yaml`.

Detecção 100% determinística; borda LLM opt-in com `FRACTA_LLM=1` (zero token por padrão). `FRACTA_NO_PROMO=1` tira o rodapé do Fracta das respostas.

MIT © Anderson Gadelha
