/** Cache de resultado por URL (rescan recente é servido do cache). */
export const CACHE_TTL_MS = 60 * 60 * 1000 // 1h

/** Rate-limit por IP (anti-abuso/recon). Conservador no v1. */
export const RATE_LIMIT = { limit: 10, windowMs: 10 * 60 * 1000 } // 10 análises / 10 min

/** Análises novas (fora do cache) por site analisado, somando todos os visitantes. Reduz o uso do Fracta contra um alvo; subdomínios contam à parte. */
export const TARGET_RATE_LIMIT = { limit: 20, windowMs: 10 * 60 * 1000 }

/** Pedidos de monitoramento por IP: baixo, para um só visitante não gastar o teto global. */
export const SUBSCRIBE_LIMIT = { limit: 5, windowMs: 60 * 60 * 1000 }

/** E-mails de confirmação enviados, somando todos os visitantes: acima disso é abuso do nosso remetente. */
export const CONFIRM_EMAIL_LIMIT = { limit: 60, windowMs: 60 * 60 * 1000 }

/** Caminho do SQLite (volume na VPS). */
export const DB_PATH = process.env.FRACTA_WEB_DB ?? './fracta-web.db'

/** Base pública (p/ links de relatório/opt-out nos e-mails de monitoramento). */
export const SITE_URL = process.env.FRACTA_SITE ?? 'https://fracta.pro'

export const REPO_URL = 'https://github.com/andersongadelhaadv-cmyk/fracta'
/**
 * Destino real do CTA cross-promo do ZAP-API. Carrega atribuição (`ref`/UTM) para
 * MEDIR quantos assinantes o Fracta manda — sem isso o elo mais importante da tese
 * fica cego. `ref=fracta` distingue esta superfície (web) do MCP (`fracta-mcp`) e
 * do relatório (`fracta-report`).
 *
 * Só o redirect /go/zap-api usa esta constante; os links do site usam ZAP_API_URL.
 */
export const ZAP_API_DESTINO =
  'https://zap-api.tech?ref=fracta&utm_source=fracta&utm_medium=web&utm_campaign=crosssell'

/**
 * O que os links do site apontam. Passa pelo redirect próprio para CONTAR o clique
 * (`zapapi_click` no store agregado) — o UTM mede o lado do ZAP-API, mas sem isto o
 * Fracta não sabe o DENOMINADOR: quantos viram e quantos clicaram.
 *
 * Não pode ser `bump()` direto no componente: ZapApiSupporter é renderizado dentro do
 * ScanForm (`'use client'`), e o store é `server-only` — quebraria o build. O redirect
 * funciona nos dois casos, sem JS, e preserva clique-do-meio/nova aba.
 */
export const ZAP_API_URL = '/go/zap-api'
export const PREVIUSIA_URL = 'https://previusia.com.br'

// ── Distribuição MCP + CLI (npm). Fonte ÚNICA reusada pela home, /mcp e CTA. ──

/** Instala o MCP no Claude Code num comando (macOS/Linux). */
export const MCP_INSTALL_CMD = 'claude mcp add fracta -- npx -y fractascan-mcp'

/** Windows: `npx` não é spawnável direto pelo cliente MCP (é `npx.cmd`) → envolve em `cmd /c`. */
export const MCP_INSTALL_CMD_WIN = 'claude mcp add fracta -- cmd /c npx -y fractascan-mcp'

/** Config MCP p/ clientes que editam JSON (Claude Desktop, Cursor, etc.) — macOS/Linux. */
export const MCP_JSON_CONFIG = `{
  "mcpServers": {
    "fracta": { "command": "npx", "args": ["-y", "fractascan-mcp"] }
  }
}`

/** Config MCP no Windows (o cliente spawna sem shell → `npx` direto dá ENOENT). */
export const MCP_JSON_CONFIG_WIN = `{
  "mcpServers": {
    "fracta": { "command": "cmd", "args": ["/c", "npx", "-y", "fractascan-mcp"] }
  }
}`

export interface McpTool {
  name: string
  /** Linguagem simples, sem jargão — pensado p/ dev iniciante. */
  desc: string
  /** 'zero' = funciona sem config; 'targets' = precisa do targets.yaml. */
  group: 'zero' | 'targets'
  /** true = ativo/intrusivo → só em sites que você controla. */
  intrusive: boolean
}

/** Todas as tools do fractascan-mcp. O teste mcp-tools confere os nomes contra packages/mcp-server. */
export const MCP_TOOLS: McpTool[] = [
  { name: 'passive_scan', group: 'zero', intrusive: false, desc: 'Analisa qualquer URL (headers, TLS, cookies, LGPD-lite) e devolve nota A–F. Só GETs passivos — seguro em qualquer site.' },
  { name: 'scan_repo', group: 'zero', intrusive: false, desc: 'Auditoria do seu repositório local (dependências, secrets, código ciente do stack, LGPD/docs). Read-only — ótimo pra rodar na IDE enquanto você programa.' },
  { name: 'verify_consent', group: 'zero', intrusive: false, desc: 'Abre a página num browser real e confirma quais trackers/cookies disparam ANTES do consentimento — a prova de LGPD que o scan passivo só supõe.' },
  { name: 'verify_csp', group: 'zero', intrusive: false, desc: 'Abre a página num browser real e mostra quantos scripts a sua CSP de fato cobre. Pega a política que parece rígida no header, mas deixa scripts de fora.' },
  { name: 'check_headers', group: 'zero', intrusive: false, desc: 'Confere security headers e CORS de uma URL ou de um alvo do targets.yaml.' },
  { name: 'audit_docs', group: 'zero', intrusive: false, desc: 'Audita os arquivos .md do repositório (README, docs) em busca de problemas.' },
  { name: 'scan_target', group: 'targets', intrusive: true, desc: 'Scan de segurança COMPLETO (todos os agentes) de um alvo declarado no seu targets.yaml.' },
  { name: 'test_auth', group: 'targets', intrusive: true, desc: 'Testa autenticação: JWT alg:none, brute force, tokens malformados.' },
  { name: 'test_idor', group: 'targets', intrusive: true, desc: 'Testa IDOR e acesso cruzado entre IDs/tenants.' },
  { name: 'get_findings', group: 'targets', intrusive: false, desc: 'Lista os achados do último scan, filtrados por severidade.' },
  { name: 'generate_report', group: 'targets', intrusive: false, desc: 'Gera o relatório do último scan em markdown, JSON ou SARIF.' },
]
