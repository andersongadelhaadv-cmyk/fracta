#!/usr/bin/env node
import { readFile, writeFile, access, mkdir } from 'fs/promises'
import { dirname } from 'path'
import { parse as parseYaml } from 'yaml'
import { parseCliArgs, parseFailOn, CliUsageError } from './args.js'
import { FractaOrchestrator, ConfigError, assertUsableTarget } from '@fracta/core'
import type { Target, ScanDepth } from '@fracta/core'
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
import pkg from '../package.json' with { type: 'json' }
import { clean } from './terminal.js'

const BANNER = `
███████╗██████╗  █████╗  ██████╗████████╗ █████╗
██╔════╝██╔══██╗██╔══██╗██╔════╝╚══██╔══╝██╔══██╗
█████╗  ██████╔╝███████║██║        ██║   ███████║
██╔══╝  ██╔══██╗██╔══██║██║        ██║   ██╔══██║
██║     ██║  ██║██║  ██║╚██████╗   ██║   ██║  ██║
╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝   ╚═╝   ╚═╝  ╚═╝

The Complete SaaS Audit Framework — v${pkg.version}
`

interface TargetsFile {
  targets: Record<string, Omit<Target, 'name'>>
}

async function loadTargets(configPath: string): Promise<Target[]> {
  const raw = await readFile(configPath, 'utf-8')
  const resolved = raw.replace(/\$\{([^}]+)\}/g, (_, key) => process.env[key] ?? '')
  const parsed = parseYaml(resolved) as TargetsFile
  const targets = Object.entries(parsed.targets).map(([name, t]) => ({ name, ...t }))
  // Erra cedo com mensagem clara se um target estiver inutilizável (ex.: `baseUrl:`
  // trocado por `url:`) — nunca deixa virar crash cru + veredito verde enganoso (#26).
  for (const t of targets) assertUsableTarget(t)
  return targets
}

async function main(): Promise<void> {
  // --version/-V ANTES do banner: `fracta --version` deve imprimir só a versão (convenção).
  let values: ReturnType<typeof parseCliArgs>['values']
  let positionals: string[]
  try {
    ;({ values, positionals } = parseCliArgs(process.argv.slice(2)))
  } catch (err) {
    if (err instanceof CliUsageError) {
      console.error(err.message)
      process.exit(1)
    }
    throw err
  }

  if (values.version) {
    console.log(pkg.version)
    process.exit(0)
  }

  const command = positionals[0] ?? 'scan'
  // `url --json` vai para um pipe: nada além do JSON na saída.
  if (command !== 'url' || values.help) console.log(BANNER)

  const VALID_COMMANDS = ['url', 'scan', 'docs', 'verify', 'verify-csp', 'init', 'help'] as const
  type ValidCommand = typeof VALID_COMMANDS[number]

  if (!VALID_COMMANDS.includes(command as ValidCommand)) {
    console.error(`[Fracta] Unknown command: "${command}"`)
    console.error(`         Valid commands: ${VALID_COMMANDS.join(', ')}`)
    console.error(`         Run "fracta --help" for usage.`)
    process.exit(1)
  }

  if (values.help || command === 'help') {
    console.log(`
Usage: fracta <command> [options]

Commands:
  url <url>     Análise passiva de um site público, sem configuração: nota A–F e correções.
                Só alcança endereço público; para localhost ou staging interno, use scan.
  scan          Run full security scan (default)
  docs          Run documentation audit only
  verify <url>      Verificação em runtime (browser) de consentimento/trackers.
  verify-csp <url>  Prova em runtime (browser) a COBERTURA da CSP: quantos <script>
                    a política de fato cobre (pega "CSP estrita mas N sem nonce").
  init [path]   Cria um targets.yaml inicial comentado (default: ./configs/targets.yaml).

Options:
  -t, --target      Target name from targets.yaml (default: all)
  -c, --config      Path to targets.yaml (default: ./configs/targets.yaml)
  -d, --depth       Scan depth: quick | full | paranoid (default: full)
  -o, --output      Output directory (default: ./fracta-reports)
  --state           SQLite state file for regression tracking (default: ./fracta-state.db)
  --no-state        Disable cross-run state (no regression; suppressions still apply)
  --llm             OPT-IN: enable the LLM edge (prioritization/fix drafting).
                    CONSOME TOKENS. Default OFF → zero tokens. Requires ANTHROPIC_API_KEY.
                    Modelo via FRACTA_LLM_MODEL (default claude-opus-4-8; use um mais barato p/ economizar).
  --no-llm          (redundante; LLM já é off por padrão) força o LLM desligado
  --fail-on         Severities that cause exit(1) (default: critical,high).
                    Nome desconhecido é erro. Veredito inconclusivo também sai 1.
  --json            (url) imprime só o JSON do resultado
  --docs-path       Repo path for the dedicated 'docs' command (default: ./).
                    In 'scan', DOCS uses the target's repoPath and skips if absent.
  --force           (init) sobrescreve um targets.yaml existente
  -v, --verbose     Verbose output
  -V, --version     Imprime a versão e sai
  -h, --help        Show this help
`)
    process.exit(0)
  }

  if (command === 'init') {
    const { runInit } = await import('./init.js')
    const path = positionals[1] ?? (values.config as string)
    const result = await runInit(
      { path, force: values.force as boolean },
      {
        exists: async (p) => { try { await access(p); return true } catch { return false } },
        write: async (p, content) => { await mkdir(dirname(p), { recursive: true }); await writeFile(p, content, 'utf-8') },
      },
    )
    console.log(result.message)
    process.exit(result.ok ? 0 : 1)
  }

  if (command === 'url') {
    const targetUrl = positionals[1]
    if (!targetUrl) {
      console.error('[Fracta] Uso: fractascan url <url> [--json] [--fail-on critical,high]')
      process.exit(2)
    }
    const failOn = parseFailOn(values['fail-on'] as string)
    const { PassiveScanner, SsrfError } = await import('@fracta/web-scan')
    const { formatUrlCli, urlExitCode, urlJson } = await import('./url-cli-format.js')
    try {
      const result = await new PassiveScanner().scan(targetUrl)
      const color = !!process.stdout.isTTY && !process.env.NO_COLOR
      const out = values.json ? urlJson(result) : formatUrlCli(result, { color })
      // exitCode em vez de exit(): num pipe, exit() corta a saída que ainda não foi escrita.
      process.exitCode = urlExitCode(result, failOn)
      process.stdout.write(`${out}\n`)
    } catch (e) {
      const err = e as Error
      console.error(err instanceof SsrfError ? `[Fracta] Recusado: ${clean(err.message)}.` : `[Fracta] Falha na análise: ${clean(err.message)}`)
      if (/interno/.test(err.message)) console.error('         `url` só analisa endereço público. Para localhost ou staging interno, use `fracta scan` com targets.yaml.')
      process.exitCode = 1
    }
    return
  }

  if (command === 'verify') {
    const targetUrl = positionals[1]
    if (!targetUrl) {
      console.error('[Fracta] Uso: fractascan verify <url>')
      process.exit(2)
    }
    try {
      const { RuntimeVerifier } = await import('@fracta/verify')
      const report = await new RuntimeVerifier().verifyConsent(targetUrl)
      const { formatVerifyCli, verifyExitCode } = await import('./verify-cli-format.js')
      console.log(formatVerifyCli(report))
      process.exit(verifyExitCode(report))
    } catch (e) {
      const err = e as Error
      console.error(err.name === 'BrowserUnavailableError'
        ? err.message
        : `[Fracta] Falha na verificação: ${clean(err.message)}`)
      process.exit(1)
    }
  }

  if (command === 'verify-csp') {
    const targetUrl = positionals[1]
    if (!targetUrl) {
      console.error('[Fracta] Uso: fractascan verify-csp <url>')
      process.exit(2)
    }
    try {
      const { RuntimeCspVerifier } = await import('@fracta/verify')
      const { formatCspCli, cspExitCode } = await import('./csp-cli-format.js')
      const report = await new RuntimeCspVerifier().verifyCoverage(targetUrl)
      console.log(formatCspCli(report))
      process.exit(cspExitCode(report))
    } catch (e) {
      const err = e as Error
      console.error(err.name === 'BrowserUnavailableError'
        ? err.message
        : `[Fracta] Falha na auditoria de CSP: ${clean(err.message)}`)
      process.exit(1)
    }
  }

  // Regra 1: o Fracta audita UM SaaS por vez. --target é obrigatório no scan —
  // nunca varrer todos os alvos de uma vez (blast radius contido a um produto).
  if (command === 'scan' && !values.target) {
    console.error('[Fracta] --target é obrigatório: o Fracta audita UM SaaS por vez (blast radius contido).')
    console.error('         Ex: fracta scan --target doutor-inss')
    process.exit(1)
  }

  let targets: Target[]
  try {
    targets = await loadTargets(values.config as string)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      console.error(`[Fracta] Arquivo de alvos não encontrado: ${values.config}`)
      console.error('         Crie um com `npx fractascan init` ou aponte outro com --config. Só quer a nota de um site? `npx fractascan url https://seusite.com.br`')
    } else {
      console.error(`[Fracta] Error reading config: ${values.config}\n${String(err)}`)
    }
    process.exit(1)
  }

  if (values.target) {
    targets = targets.filter(t => t.name === values.target)
    if (targets.length === 0) {
      console.error(`[Fracta] Target "${values.target}" not found in ${values.config}`)
      process.exit(1)
    }
  }

  const VALID_DEPTHS: ScanDepth[] = ['quick', 'full', 'paranoid']
  const depthArg = values.depth as string
  if (!VALID_DEPTHS.includes(depthArg as ScanDepth)) {
    console.error(`[Fracta] Invalid --depth value: "${depthArg}"`)
    console.error(`         Valid values: ${VALID_DEPTHS.join(', ')}`)
    process.exit(1)
  }
  const depth = depthArg as ScanDepth
  const failOn = parseFailOn(values['fail-on'] as string)
  const docsPath = values['docs-path'] as string

  // `docs` roda só o DOCS Agent, seja qual for a lista `agents` do target.
  if (command === 'docs') targets = targets.map(t => ({ ...t, agents: undefined }))

  const allAgents = command === 'docs'
    ? [new DocsAgent(docsPath)]
    : [
        new HeadersAgent(),
        new DnsAgent(),
        new AuthAgent(),
        new IdorAgent(),
        // No scan, o DOCS Agent deriva o repo de `target.repoPath` e PULA se ausente
        // — nunca cai no cwd (escanearia o próprio Fracta). O override `--docs-path`
        // vale só para o comando dedicado `fracta docs`.
        new DocsAgent(),
        new TenantAgent(),
        new RaceAgent(),
        new StripeAgent(),
        new DependenciesAgent(),
        new SecretsAgent(),
        new StackAgent(),
        new InfraAgent(),
        new SemgrepAgent(),
        new ComplianceAgent(),
        new NestJSSkill(),
        new PrismaSkill(),
        new SupabaseSkill(),
      ]

  // Estado entre runs é OPCIONAL. Se o store não puder ser criado (ex.: Node < 22.5
  // sem node:sqlite, ou fs read-only), degrada para "sem estado" — a detecção segue
  // intacta (regra Fase 2: falha de persistência nunca derruba a detecção).
  let store: SqliteFindingStore | undefined
  if (!values['no-state']) {
    try {
      store = new SqliteFindingStore(values.state as string)
    } catch (err) {
      console.warn(`[Fracta] Estado entre runs indisponível: ${(err as Error).message}`)
      console.warn(`[Fracta] Seguindo SEM regressão (detecção e supressão intactas). Use --no-state para silenciar.`)
    }
  }

  // Borda LLM: OPT-IN. Só liga com --llm (e exige ANTHROPIC_API_KEY). Default OFF →
  // ZERO tokens. `--no-llm` mantém compat (força off). A detecção nunca depende dela.
  const llmOn = (values.llm as boolean) && !(values['no-llm'] as boolean)
  if (values.llm && !process.env.ANTHROPIC_API_KEY) {
    console.warn('[Fracta] --llm pedido, mas ANTHROPIC_API_KEY ausente — seguindo SEM LLM (zero tokens).')
  }
  const enricher = llmOn ? new LlmEnricher({ verbose: values.verbose as boolean }) : undefined
  if (enricher) {
    console.log(`[Fracta] LLM enrichment LIGADO — CONSOME TOKENS (modelo: ${process.env.FRACTA_LLM_MODEL ?? 'claude-opus-4-8'}).`)
  }

  const orchestrator = new FractaOrchestrator({
    concurrency: 3,
    failOn,
    depth,
    verbose: values.verbose as boolean,
    store,
    enricher,
  })
  orchestrator.registerAgents(allAgents)

  const reporter = new FractaReporter({ outputDir: values.output as string, toolVersion: pkg.version })

  let anyFailed = false

  try {
    for (const target of targets) {
      const report = await orchestrator.scan(target)
      const { mdPath, jsonPath, sarifPath } = await reporter.save(report)
      console.log(`\n[Fracta] Reports saved:`)
      console.log(`  Markdown: ${mdPath}`)
      console.log(`  JSON:     ${jsonPath}`)
      console.log(`  SARIF:    ${sarifPath}  (upload no GitHub Code Scanning)`)
      if (report.resumo.regressoes > 0) {
        console.log(`  ⏪ Regressões detectadas: ${report.resumo.regressoes}`)
      }
      if (!report.passed) anyFailed = true
    }
  } finally {
    store?.close()
  }

  process.exit(anyFailed ? 1 : 0)
}

main().catch(err => {
  if (err instanceof ConfigError) console.error(`[Fracta] ${err.message}`)
  else console.error('[Fracta] Fatal error:', err)
  process.exit(1)
})
