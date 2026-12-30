#!/usr/bin/env node
import { readFile } from 'fs/promises'
import { parse as parseYaml } from 'yaml'
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { FractaOrchestrator, assertUsableTarget, parseSeverities } from '@fracta/core'
import type { Target, ScanReport, ScanDepth, TargetHealth } from '@fracta/core'
import { PassiveScanner, createSafeClient, validateScanUrl } from '@fracta/web-scan'
import { AuthAgent } from '@fracta/agent-auth'
import { HeadersAgent } from '@fracta/agent-headers'
import { DnsAgent } from '@fracta/agent-dns'
import { IdorAgent } from '@fracta/agent-idor'
import { DocsAgent } from '@fracta/agent-docs'
import { TenantAgent } from '@fracta/agent-tenant'
import { RaceAgent } from '@fracta/agent-race'
import { StripeAgent } from '@fracta/agent-stripe'
import { DependenciesAgent } from '@fracta/agent-dependencies'
import { SecretsAgent } from '@fracta/agent-secrets'
import { StackAgent } from '@fracta/agent-stack'
import { InfraAgent } from '@fracta/agent-infra'
import { SemgrepAgent } from '@fracta/agent-semgrep'
import { ComplianceAgent } from '@fracta/agent-compliance'
import { NestJSSkill } from '@fracta/skill-nestjs'
import { PrismaSkill } from '@fracta/skill-prisma'
import { SupabaseSkill } from '@fracta/skill-supabase'
import { FractaReporter } from '@fracta/reporter'
import { SqliteFindingStore } from '@fracta/store'
import { LlmEnricher } from '@fracta/llm'
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import pkg from '../package.json' with { type: 'json' }
import { fmtFinding } from './sast-format.js'
import { scanSummary, statusText } from './scan-format.js'
import { looksLikeUrl, repoScanName, targetFromUrl } from './target-resolver.js'
import { promoFooter } from './promo.js'
import { oneLine, safeJson, untrustedBlock } from './untrusted.js'

// Silencia SÓ o ExperimentalWarning do `node:sqlite` (usamos o SQLite builtin de propósito).
// Sem isso o stderr do cliente MCP recebe o aviso a cada start (ruído). Demais avisos passam.
// Precisa rodar ANTES do probe/store abaixo, que é quem toca o node:sqlite.
{
  const orig = process.emitWarning.bind(process)
  process.emitWarning = ((w: string | Error, ...rest: unknown[]) => {
    const msg = typeof w === 'string' ? w : w?.message ?? ''
    if (/SQLite is an experimental feature/i.test(msg)) return
    return (orig as (...a: unknown[]) => void)(w, ...rest)
  }) as typeof process.emitWarning
}

// ── Auto-elevação para Node 22+ (estado entre runs no MCP) ──────────────────────
// O store usa `node:sqlite`, builtin só em Node >=22.5. Quando o cliente MCP invoca
// este server sob um Node mais antigo (ex.: o Node 20 de sistema da VPS), re-executa
// o processo sob um Node 22 ESCOPADO se houver um disponível — assim regressão/supressão
// ligam sem depender do config do cliente (que pode estar fora do nosso alcance).
// Guard `FRACTA_REEXEC` evita loop. No-op se já há node:sqlite (Node>=22.5) ou se nenhum
// binário Node 22 for encontrado (ex.: dev local Windows) → segue sem estado (degradação graciosa).
function hasNodeSqlite(): boolean {
  try {
    createRequire(import.meta.url)('node:sqlite')
    return true
  } catch {
    return false
  }
}
if (!process.env.FRACTA_REEXEC && !hasNodeSqlite()) {
  const node22 = [process.env.FRACTA_NODE, '/opt/node-22/bin/node']
    .filter((p): p is string => Boolean(p))
    .find((p) => existsSync(p))
  if (node22 && process.argv[1]) {
    const res = spawnSync(node22, [process.argv[1], ...process.argv.slice(2)], {
      stdio: 'inherit',
      env: { ...process.env, FRACTA_REEXEC: '1' },
    })
    process.exit(res.status ?? 0)
  }
}

const TARGETS_CONFIG = process.env.TARGETS_CONFIG ?? './configs/targets.yaml'

// Estado entre execuções compartilhado por toda a sessão MCP (stdio = processo longo).
// Opcional: se o store não puder ser criado (Node < 22.5 sem node:sqlite, fs read-only),
// o servidor sobe sem estado — a detecção nunca depende da persistência (regra Fase 2).
let store: SqliteFindingStore | undefined
try {
  store = new SqliteFindingStore(process.env.FRACTA_STATE ?? './fracta-state.db')
} catch (err) {
  console.error(`[Fracta] Estado entre runs indisponível: ${(err as Error).message}`)
  console.error(`[Fracta] MCP seguindo SEM regressão (detecção e supressão intactas).`)
}

// Borda LLM no MCP: OPT-IN via FRACTA_LLM=1. A chave (ANTHROPIC_API_KEY) costuma
// viver no config do cliente MCP, então ligar por padrão gastaria tokens (Opus) em
// TODO scan_target silenciosamente. Default: SEM LLM (zero tokens) — detecção intacta.
const enricher = process.env.FRACTA_LLM === '1' ? new LlmEnricher() : undefined

async function loadTargets(): Promise<Target[]> {
  const raw = await readFile(TARGETS_CONFIG, 'utf-8')
  const resolved = raw.replace(/\$\{([^}]+)\}/g, (_, key) => process.env[key] ?? '')
  const parsed = parseYaml(resolved) as { targets: Record<string, Omit<Target, 'name'>> }
  const targets = Object.entries(parsed.targets).map(([name, t]) => ({ name, ...t }))
  // Valida cedo (mesma regra do CLI): um target sem `url`/`repoPath` utilizável
  // erra com mensagem clara em vez de crashar os agentes com veredito verde (#26).
  for (const t of targets) assertUsableTarget(t)
  return targets
}

/** Texto de resposta. `isError` diz ao cliente MCP que a ferramenta falhou. */
const reply = (text: string, isError = false) => ({
  content: [{ type: 'text' as const, text }],
  ...(isError ? { isError } : {}),
})

// No transporte stdio, o stdout é do JSON-RPC: resumo do scan vai para o stderr.
const log = (line: string): void => console.error(line)

function buildOrchestrator(depth: ScanDepth = 'full'): FractaOrchestrator {
  const o = new FractaOrchestrator({ depth, failOn: ['critical', 'high'], verbose: false, store, enricher, log })
  o.registerAgents([
    new HeadersAgent(), new DnsAgent(), new AuthAgent(), new IdorAgent(),
    new DocsAgent(), new TenantAgent(), new RaceAgent(),
    new StripeAgent(), new DependenciesAgent(),
    new SecretsAgent(), new StackAgent(), new InfraAgent(), new SemgrepAgent(), new ComplianceAgent(),
    new NestJSSkill(), new PrismaSkill(), new SupabaseSkill(),
  ])
  return o
}

/** Orchestrator SÓ dos agentes de repositório (SAST) — para `scan_repo` sem targets.yaml. */
function buildSastOrchestrator(repoPath: string): FractaOrchestrator {
  const healthCheck = async (): Promise<TargetHealth> => {
    const ok = existsSync(repoPath)
    return { repoAccessible: ok, status: ok ? 'healthy' : 'unreachable' }
  }
  const o = new FractaOrchestrator({ depth: 'full', failOn: ['critical', 'high'], verbose: false, store, enricher, healthCheck, log })
  o.registerAgents([
    new DependenciesAgent(), new SecretsAgent(), new StackAgent(),
    new SemgrepAgent(), new ComplianceAgent(), new DocsAgent(),
  ])
  return o
}

/**
 * Orchestrator do `check_headers` por URL solta. A URL não foi declarada pelo dono no
 * targets.yaml, então até o preflight usa o cliente que recusa IP interno em cada conexão.
 * Sem store: um host avulso não é um alvo acompanhado entre execuções.
 */
function buildUrlHeadersOrchestrator(): FractaOrchestrator {
  const createClient = createSafeClient()
  const healthCheck = async (target: Target): Promise<TargetHealth> => {
    const up = await createClient(target.url).request('/', { timeoutMs: 5_000 }).then(() => true, () => false)
    return { repoAccessible: true, stagingResponding: up, status: up ? 'healthy' : 'unreachable' }
  }
  return new FractaOrchestrator({ failOn: ['critical', 'high'], enricher, healthCheck, log })
    .registerAgent(new HeadersAgent({ createClient }))
}

const DEPTHS: readonly ScanDepth[] = ['quick', 'full', 'paranoid']
const FORMATS = ['markdown', 'json', 'sarif']

const lastReports = new Map<string, ScanReport>()

const server = new Server(
  { name: 'fracta', version: pkg.version },
  { capabilities: { tools: {} } }
)

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'passive_scan',
      description:
        'Scan PASSIVO de qualquer URL, SEM config (headers, TLS, cookies, LGPD-lite: lê a política e detecta bot-management). Zero intrusão — seguro para qualquer site. Retorna nota A–F na hora.',
      inputSchema: {
        type: 'object',
        properties: { url: { type: 'string', description: 'URL a analisar (ex.: https://exemplo.com.br)' } },
        required: ['url'],
      },
    },
    {
      name: 'scan_repo',
      description:
        'Auditoria SAST do REPOSITÓRIO local, SEM config (dependências, secrets, SAST stack-aware + SAST SEMÂNTICO via semgrep/dataflow quando instalado, LGPD/compliance, docs). Read-only. Ideal para auditar o projeto que você está desenvolvendo, na IDE. (semgrep ausente → skip honesto, não falso-verde.)',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Caminho do repositório (default: diretório atual)' },
          stack: { type: 'array', items: { type: 'string' }, description: 'Stack p/ checks dedicados (ex.: ["nestjs","prisma"]). Opcional.' },
        },
      },
    },
    {
      name: 'verify_consent',
      description:
        'Verificação em RUNTIME (browser headless) do comportamento de consentimento: carrega a página, captura trackers/cookies que disparam ANTES de qualquer consentimento e detecta CMP real. Confirma com evidência o que o passive_scan só supõe. Funciona com o Google Chrome do sistema ou `npx playwright install chromium`; use em sites que você autoriza. SSRF: bloqueia requests diretos a hosts internos, valida cada hop de redirect por-hop (302→host interno é abortado antes de o browser alcançá-lo) e recusa navegação que aterrisse em host privado — use ainda assim só em alvos autorizados.',
      inputSchema: {
        type: 'object',
        properties: { url: { type: 'string', description: 'URL a verificar (ex.: https://exemplo.com.br)' } },
        required: ['url'],
      },
    },
    {
      name: 'verify_csp',
      description:
        'READ-ONLY, prova em RUNTIME (browser headless) a COBERTURA da CSP — não só o header. Carrega a página, captura os SecurityPolicyViolationEvent reais e mostra quantos <script> a política de fato cobre. Pega o caso "CSP estrita e bonita, mas N scripts sem nonce" que um check de header jamais pegaria. Aceite uma URL direta, sem config. Precisa do Chrome do sistema ou `npx playwright install chromium`.',
      inputSchema: {
        type: 'object',
        properties: { url: { type: 'string', description: 'URL a auditar (ex.: https://exemplo.com.br)' } },
        required: ['url'],
      },
    },
    {
      name: 'scan_target',
      description: 'Executa scan completo de segurança em um target configurado no targets.yaml',
      inputSchema: {
        type: 'object',
        properties: {
          target: { type: 'string', description: 'Nome do target (ex: doutor-inss)' },
          depth: { type: 'string', enum: ['quick', 'full', 'paranoid'], description: 'Profundidade do scan' },
        },
        required: ['target'],
      },
    },
    {
      name: 'test_auth',
      description: 'Testa autenticação: JWT alg:none, brute force, tokens malformados',
      inputSchema: { type: 'object', properties: { target: { type: 'string' } }, required: ['target'] },
    },
    {
      name: 'test_idor',
      description: 'Testa IDOR: acesso direto por ID + enumeração. Se o target tiver `crossTenant` (2ª conta + `ownedResources`) no targets.yaml, PROVA isolamento multi-tenant com 2 contas reais (A tenta ler recurso de B → 200 = vazamento CONFIRMADO). Intrusivo/autenticado: use em staging.',
      inputSchema: { type: 'object', properties: { target: { type: 'string' } }, required: ['target'] },
    },
    {
      name: 'check_headers',
      description:
        'READ-ONLY (só um GET dos response headers) — seguro em PRODUÇÃO, sem intrusão. Aceite uma URL direta (ex.: https://exemplo.com.br) SEM config nenhuma, ou o nome de um target do targets.yaml. Verifica security headers (CSP, HSTS, X-Frame-Options…) e configuração de CORS. URL direta só alcança host público; para alvo interno/localhost, declare-o no targets.yaml.',
      inputSchema: {
        type: 'object',
        properties: { target: { type: 'string', description: 'URL http(s) direta (recomendado) OU nome de um target do targets.yaml' } },
        required: ['target'],
      },
    },
    {
      name: 'audit_docs',
      description: 'Audita arquivos .md do repositório',
      inputSchema: {
        type: 'object',
        properties: { repoPath: { type: 'string', description: 'Caminho do repositório (default: ./)' } },
      },
    },
    {
      name: 'get_findings',
      description: 'Retorna findings do último scan filtrados por severidade',
      inputSchema: {
        type: 'object',
        properties: {
          target: { type: 'string' },
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
        },
      },
    },
    {
      name: 'generate_report',
      description: 'Gera relatório do último scan em markdown, JSON ou SARIF 2.1.0 (para subir no GitHub Code Scanning e virar control de CI)',
      inputSchema: {
        type: 'object',
        properties: {
          target: { type: 'string' },
          format: { type: 'string', enum: ['markdown', 'json', 'sarif'], default: 'markdown' },
        },
        required: ['target'],
      },
    },
  ],
}))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params
  const a = (args ?? {}) as Record<string, string>

  try {
    // ── Zero-config: scan passivo de qualquer URL (reusa o motor do fracta.pro) ──
    if (name === 'passive_scan') {
      const url = a.url
      if (!url) return reply('Informe `url`.', true)
      const r = await new PassiveScanner().scan(url)
      const head = r.verdict === 'inconclusive'
        ? 'INCONCLUSIVO (alvo não avaliável — ausência de achados ≠ seguro)'
        : `Nota ${r.grade} (${r.score}/100)`
      const bySev = r.findings.reduce<Record<string, number>>((m, f) => ((m[f.severity] = (m[f.severity] ?? 0) + 1), m), {})
      const lines = r.findings.map(fmtFinding)
      const txt = `Scan passivo de ${r.url}\n${r.finalUrl ? `O site redirecionou: a ${r.grade ? 'nota' : 'análise'} é da página de ${new URL(r.finalUrl).host}, não de ${new URL(r.url).host}.\n` : ''}${head} · checks: ${r.checks.map(c => `${c.name}=${c.status}`).join(', ')}\nSeveridades: ${JSON.stringify(bySev)}\n\n${lines.length > 0 ? untrustedBlock(lines.join('\n')) : '(sem achados nos checks executados)'}`
      return reply(txt + promoFooter())
    }

    // ── Zero-config: auditoria SAST do repositório local (sem targets.yaml) ──
    if (name === 'scan_repo') {
      const path = (a.path && a.path.trim()) || process.cwd()
      if (!existsSync(path)) return reply(`Caminho não encontrado: ${path}`, true)
      const rawStack = (args as Record<string, unknown> | undefined)?.stack
      const stack = Array.isArray(rawStack) ? rawStack.map(String) : []
      const target: Target = { name: repoScanName(path), url: 'file://local', stack, repoPath: path }
      const report = await buildSastOrchestrator(path).scan(target)
      lastReports.set(target.name, report)
      lastReports.set('repo-scan', report) // atalho: último scan_repo da sessão
      const { mdPath } = await new FractaReporter({ toolVersion: pkg.version }).save(report)
      const ativos = report.findings.filter(f => f.status !== 'suppressed')
      const lines = ativos.slice(0, 40).map(fmtFinding)
      const more = ativos.length > 40 ? `\n… +${ativos.length - 40} achados` : ''
      const txt = `Auditoria SAST de ${path}\n${scanSummary(report)}\nRelatório: ${mdPath}\n\n${lines.length > 0 ? untrustedBlock(lines.join('\n')) : '(sem achados)'}${more}`
      return reply(txt + promoFooter())
    }

    if (name === 'verify_consent') {
      const url = a.url
      if (!url) return reply('Informe `url`.', true)
      try {
        const { RuntimeVerifier } = await import('@fracta/verify')
        const report = await new RuntimeVerifier().verifyConsent(url)
        const { formatVerifyReport } = await import('./verify-format.js')
        return reply(formatVerifyReport(report))
      } catch (e) {
        const msg = e instanceof Error && e.name === 'BrowserUnavailableError'
          ? e.message
          : `Falha na verificação em runtime.\n${untrustedBlock(oneLine(e instanceof Error ? e.message : String(e)))}`
        return reply(msg, true)
      }
    }

    if (name === 'verify_csp') {
      const url = a.url
      if (!url) return reply('Informe `url`.', true)
      try {
        const { RuntimeCspVerifier } = await import('@fracta/verify')
        const report = await new RuntimeCspVerifier().verifyCoverage(url)
        const { formatCspReport } = await import('./csp-format.js')
        return reply(formatCspReport(report))
      } catch (e) {
        const msg = e instanceof Error && e.name === 'BrowserUnavailableError'
          ? e.message
          : `Falha na auditoria de CSP em runtime.\n${untrustedBlock(oneLine(e instanceof Error ? e.message : String(e)))}`
        return reply(msg, true)
      }
    }

    if (name === 'scan_target' || name === 'test_auth' || name === 'test_idor' || name === 'check_headers') {
      // Gate-by-type: check_headers é READ-ONLY (um GET), então aceita URL direta
      // sem targets.yaml — o config existe para PROTEGER os scans intrusivos
      // (auth/idor/scan_target), não um GET de headers seguro em prod.
      let target: Target | undefined
      const looseUrl = name === 'check_headers' && looksLikeUrl(a.target)
      if (looseUrl) {
        await validateScanUrl(a.target.trim()) // recusa alvo interno com o motivo na resposta
        target = targetFromUrl(a.target)
      } else {
        const targets = await loadTargets()
        target = targets.find(t => t.name === a.target)
        if (!target) {
          const hint = name === 'check_headers'
            ? ` — ou passe uma URL http(s) direta (ex.: https://exemplo.com.br), sem config.`
            : ''
          return reply(`Target "${a.target}" não encontrado no targets.yaml${hint}`, true)
        }
      }

      let agentFilter: string[] | undefined
      if (name === 'test_auth') agentFilter = ['AUTH Agent']
      else if (name === 'test_idor') agentFilter = ['IDOR Agent']
      else if (name === 'check_headers') agentFilter = ['HEADERS Agent']

      const scopedTarget = agentFilter ? { ...target, agents: agentFilter } : target
      const depth = (a.depth as ScanDepth) ?? 'full'
      if (!DEPTHS.includes(depth)) return reply(`depth inválido: "${depth}". Valores válidos: ${DEPTHS.join(', ')}.`, true)
      const report = await (looseUrl ? buildUrlHeadersOrchestrator() : buildOrchestrator(depth)).scan(scopedTarget)
      lastReports.set(a.target, report)

      const reporter = new FractaReporter({ toolVersion: pkg.version })
      const { mdPath } = await reporter.save(report)

      return reply(`Scan concluído. ${scanSummary(report)}\nRelatório: ${mdPath}` + promoFooter())
    }

    if (name === 'audit_docs') {
      const repoPath = a.repoPath ?? './'
      const docsTarget: Target = { name: 'docs-audit', url: 'file://local', stack: [] }
      const o = new FractaOrchestrator({ depth: 'full', log })
      o.registerAgents([new DocsAgent(repoPath)])
      const report = await o.scan(docsTarget)
      lastReports.set('docs-audit', report)
      return reply(`Docs audit: ${report.summary.total} findings. Medium: ${report.summary.medium}, Low: ${report.summary.low}. ${statusText(report)}` + promoFooter())
    }

    if (name === 'get_findings') {
      const report = lastReports.get(a.target ?? 'docs-audit')
      if (!report) return reply('Nenhum scan encontrado. Execute scan_target primeiro.', true)
      const [severity] = a.severity ? parseSeverities([a.severity], '`severity`') : []
      const findings = severity ? report.findings.filter(f => f.severity === severity) : report.findings
      return reply(untrustedBlock(safeJson(findings)))
    }

    if (name === 'generate_report') {
      const report = lastReports.get(a.target)
      if (!report) return reply('Nenhum scan encontrado. Execute scan_target primeiro.', true)
      if (a.format && !FORMATS.includes(a.format)) return reply(`format inválido: "${a.format}". Valores válidos: ${FORMATS.join(', ')}.`, true)
      const reporter = new FractaReporter({ toolVersion: pkg.version })
      const { mdPath, jsonPath, sarifPath } = await reporter.save(report)
      const path = a.format === 'json' ? jsonPath : a.format === 'sarif' ? sarifPath : mdPath
      return reply(`Relatório salvo em: ${path}` + promoFooter())
    }

    return reply(`Tool desconhecida: ${name}`, true)
  } catch (err) {
    return reply(`Erro: ${oneLine(err instanceof Error ? err.message : String(err), 1000)}`, true)
  }
})

const transport = new StdioServerTransport()
await server.connect(transport)
