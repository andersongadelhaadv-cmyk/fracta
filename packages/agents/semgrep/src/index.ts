import { existsSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import type { SecurityAgent, ScanScope, Finding, AgentCategory, Severity, Confidence } from '@fracta/core'
import { SkippedCheck, stableFindingId, createSnippetKeyer, runCommand } from '@fracta/core'

/** Subconjunto do resultado do `semgrep --json` que consumimos. */
export interface SemgrepRawResult {
  check_id: string
  path: string
  start: { line: number }
  extra: {
    message?: string
    severity?: 'ERROR' | 'WARNING' | 'INFO' | string
    metadata?: {
      cwe?: string[]
      owasp?: string[]
      confidence?: string
      references?: string[]
    }
    lines?: string
  }
}

export type SemgrepOutcome =
  | { kind: 'skip'; reason: string }
  | { kind: 'error'; reason: string }
  /** `partial` = há resultado, mas parte da análise falhou (vira ressalva no relatório). */
  | { kind: 'findings'; results: SemgrepRawResult[]; partial?: string; ignoredPaths?: string[] }

/** O que o próprio repositório auditado mandou o semgrep não mostrar. */
export interface SemgrepSuppression {
  /** Achados em linha com comentário `nosemgrep`. */
  nosem: SemgrepRawResult[]
  /** Arquivos pulados por um `.semgrepignore` do repositório. */
  ignoredPaths: string[]
}

export type SemgrepScanner = (
  repoPath: string,
  timeoutMs: number,
) => Promise<SemgrepRawResult[] | ({ results: SemgrepRawResult[]; partial?: string } & Partial<SemgrepSuppression>)>

/** Assinaturas de "binário não encontrado" (pt-BR/en, Windows/POSIX) — igual ao gitleaks. */
function looksLikeMissingBinary(stderr: string): boolean {
  return /reconhecido|recognized|command not found|no such file|cannot find|n[ãa]o encontrad|not found/i.test(stderr)
}

/**
 * Decisão PURA sobre a saída do semgrep (testável sem o binário). Regra do #8:
 * binário ausente → skip honesto (nunca "limpo"); saída ininteligível com erro →
 * error visível; JSON válido → findings (mesmo vazio = limpo de verdade), desde que o
 * semgrep não tenha relatado falha: exit code fora de 0/1 ou `errors[]` de nível error.
 */
export function interpretSemgrep(input: { code: number | null; stdout: string; stderr: string }): SemgrepOutcome {
  const { code, stdout, stderr } = input
  if (looksLikeMissingBinary(stderr) && !stdout.trim()) {
    return { kind: 'skip', reason: 'semgrep não encontrado no PATH — SAST semântico não executado (instale: `pipx install semgrep`)' }
  }
  const trimmed = stdout.trim()
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as {
        results?: SemgrepRawResult[]
        errors?: Array<{ level?: string; message?: string }>
        paths?: { skipped?: Array<{ path: string; reason: string }> }
      }
      if (Array.isArray(parsed.results)) {
        const { results } = parsed
        const skipped = (parsed.paths?.skipped ?? []).filter(p => p.reason === 'semgrepignore_patterns_match').map(p => p.path)
        const ignored = skipped.length ? { ignoredPaths: skipped } : {}
        const errors = parsed.errors ?? []
        const failed = (code !== 0 && code !== 1) || errors.some(e => e.level === 'error')
        if (!failed && errors.length === 0) return { kind: 'findings', results, ...ignored }
        const detail = `code ${code}${errors.length ? `, ${errors.length} erro(s): ${(errors[0].message ?? '').slice(0, 200)}` : ''}`
        // Falha sem resultado não é "limpo"; com resultado, entrega o que achou e avisa.
        if (failed && results.length === 0) return { kind: 'error', reason: `semgrep não concluiu a análise (${detail})` }
        return { kind: 'findings', results, partial: detail, ...ignored }
      }
    } catch { /* cai no tratamento de erro abaixo */ }
  }
  // Com --json o semgrep sempre imprime JSON: sem ele, nem code 0 prova que houve análise.
  return { kind: 'error', reason: `semgrep terminou com code ${code} e saída não-parseável: ${(stderr || stdout).slice(0, 200)}` }
}

const SEV: Record<string, Severity> = { ERROR: 'high', WARNING: 'medium', INFO: 'low' }
const CONF: Record<string, Confidence> = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low' }

/** Traduz resultados do semgrep em Findings do Fracta — pura/testável. */
export function mapSemgrepFindings(input: { saas: string; runId: string; results: SemgrepRawResult[] }): Finding[] {
  const { saas, runId, results } = input
  const keyOf = createSnippetKeyer()
  return results.map((r) => {
    const severity = SEV[String(r.extra.severity).toUpperCase()] ?? 'medium'
    // Confiança: do metadata do semgrep; default `medium` (semgrep pode gerar FP → não afirma `high` à toa).
    const confidence = CONF[String(r.extra.metadata?.confidence ?? '').toUpperCase()] ?? 'medium'
    const cwe = r.extra.metadata?.cwe ?? []
    const owasp = r.extra.metadata?.owasp ?? []
    const refs = [...cwe, ...owasp, ...(r.extra.metadata?.references ?? [])]
    const shortRule = r.check_id.split('.').slice(-2).join('.') || r.check_id
    return {
      id: stableFindingId({ saas, camada: 'code', rule: keyOf(`semgrep:${r.check_id}`, r.path, r.extra.lines ?? ''), location: r.path }),
      runId,
      agent: 'SEMGREP Agent',
      category: 'code' as AgentCategory,
      camada: 'code' as AgentCategory,
      severity,
      confidence,
      title: `SAST (semgrep): ${shortRule} — ${r.path}:${r.start.line}`,
      description: `${r.extra.message ?? r.check_id} (regra: ${r.check_id}). Análise semântica/dataflow — não é só regex.`,
      location: { file: r.path, line: r.start.line },
      evidence: r.extra.lines ? `${r.path}:${r.start.line} — ${r.extra.lines.trim().slice(0, 200)}` : `${r.path}:${r.start.line}`,
      recommendation: r.extra.message ?? 'Reveja o trecho sinalizado pelo semgrep e aplique a correção da regra.',
      references: refs.length ? refs : ['https://semgrep.dev/'],
      createdAt: new Date(),
    }
  })
}

/** Ruleset default: pack de segurança do semgrep. Configurável via FRACTA_SEMGREP_CONFIG. */
const DEFAULT_CONFIG = process.env.FRACTA_SEMGREP_CONFIG ?? 'p/security-audit'

/**
 * Classifica um erro de execução do semgrep num MOTIVO de skip honesto (ou `null`
 * = re-lançar como erro real). Pura/testável. Cobre: binário ausente (ENOENT) e
 * timeout (o semgrep no Windows cai no pysemgrep lento e pendura) — ambos viram
 * `skipped`, nunca derrubam o scan.
 */
export function semgrepSkipReasonFor(err: unknown): string | null {
  const e = err as NodeJS.ErrnoException
  if (e?.code === 'ENOENT') {
    return 'semgrep não encontrado no PATH — SAST semântico não executado (instale: `pipx install semgrep`)'
  }
  if (/timeout/i.test(e?.message ?? '')) {
    return 'semgrep excedeu o tempo — SAST semântico não concluído (é lento no Windows; rode em CI/Linux ou ajuste FRACTA_SEMGREP_TIMEOUT)'
  }
  return null
}

/**
 * O semgrep chama `git ls-files` dentro do repositório auditado, e um `core.fsmonitor` no
 * `.git/config` dele seria executado. Configuração por ambiente vence a do repositório.
 * GIT_CONFIG_PARAMETERS cobre git anterior ao 2.31, que não conhece GIT_CONFIG_COUNT.
 */
function safeGitEnv(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const n = Number(env.GIT_CONFIG_COUNT) || 0
  return {
    GIT_CONFIG_COUNT: String(n + 1),
    [`GIT_CONFIG_KEY_${n}`]: 'core.fsmonitor',
    [`GIT_CONFIG_VALUE_${n}`]: 'false',
    GIT_CONFIG_PARAMETERS: `${env.GIT_CONFIG_PARAMETERS ?? ''} 'core.fsmonitor=false'`.trim(),
  }
}

/** Mesma regra do semgrep: comentário na linha do achado ou na anterior, com ids opcionais. */
export function hasNosem(lines: string[], line: number, checkId: string): boolean {
  // Na linha anterior só vale comentário sozinho: depois de código, ele é daquela linha.
  const m = / nosem(?:grep)?\b(?::\s*([\w.,\s-]+))?/i.exec(lines[line - 1] ?? '')
    ?? /^[^a-zA-Z0-9]* nosem(?:grep)?\b(?::\s*([\w.,\s-]+))?/i.exec(lines[line - 2] ?? '')
  if (!m) return false
  const ids = m[1]?.split(/[,\s]+/).filter(Boolean) ?? []
  return ids.length === 0 || ids.some(id => checkId === id || checkId.endsWith(`.${id}`))
}

async function splitNosem(results: SemgrepRawResult[]): Promise<{ results: SemgrepRawResult[]; nosem: SemgrepRawResult[] }> {
  const files = new Map<string, string[]>()
  const out = { results: [] as SemgrepRawResult[], nosem: [] as SemgrepRawResult[] }
  for (const r of results) {
    if (!files.has(r.path)) files.set(r.path, (await readFile(r.path, 'utf8').catch(() => '')).split('\n'))
    ;(hasNosem(files.get(r.path)!, r.start.line, r.check_id) ? out.nosem : out.results).push(r)
  }
  return out
}

/** Sem arquivo próprio, o semgrep usa a lista padrão dele (testes, vendor): isso não é escolha do alvo. */
function ignoredByTarget(paths: string[]): string[] {
  const seen = new Map<string, boolean>()
  const covered = (dir: string): boolean => {
    let hit = seen.get(dir)
    if (hit === undefined) {
      hit = existsSync(join(dir, '.semgrepignore')) || (dirname(dir) !== dir && covered(dirname(dir)))
      seen.set(dir, hit)
    }
    return hit
  }
  return paths.filter(p => covered(dirname(resolve(p))))
}

export const defaultSemgrepScan: SemgrepScanner = async (repoPath, timeoutMs) => {
  let code: number | null
  let stdout = ''
  let stderr = ''
  try {
    const result = await runCommand(
      'semgrep',
      [
        'scan', '--config', DEFAULT_CONFIG, '--json',
        // `--verbose` lista no JSON os arquivos pulados; `--disable-nosem` devolve também o que
        // um comentário do repositório esconderia (separado depois, nunca omitido em silêncio).
        '--verbose', '--disable-nosem',
        // Respeita .gitignore (pula node_modules/dist) — SEM isto varreria tudo.
        // Auto-bounds do próprio semgrep para não pendurar: timeout por-regra/arquivo,
        // desiste do arquivo após 3 regras estourarem, sem telemetria de rede.
        '--timeout', '15', '--timeout-threshold', '3', '--metrics=off', '--disable-version-check',
        repoPath,
      ],
      { timeoutMs, env: safeGitEnv() },
    )
    code = result.code
    stdout = result.stdout
    stderr = result.stderr
  } catch (err) {
    // ENOENT (ausente) e timeout (semgrep lento no Windows) → SKIP honesto, NUNCA
    // trava/erra o scan inteiro. Em CI/Linux o core rápido roda em segundos.
    const reason = semgrepSkipReasonFor(err)
    if (reason) throw new SkippedCheck(reason, true)
    throw err
  }
  const outcome = interpretSemgrep({ code, stdout, stderr })
  if (outcome.kind === 'skip') throw new SkippedCheck(outcome.reason, true)
  if (outcome.kind === 'error') throw new Error(outcome.reason)
  return {
    ...await splitNosem(outcome.results),
    partial: outcome.partial,
    ignoredPaths: ignoredByTarget(outcome.ignoredPaths ?? []),
  }
}

const LIST_MAX = 20
const list = (items: string[]): string =>
  items.slice(0, LIST_MAX).join('; ') + (items.length > LIST_MAX ? `; e mais ${items.length - LIST_MAX}` : '')

/**
 * SAST SEMÂNTICO via semgrep (dataflow/taint) — o salto de "linter regex" para
 * "engine". Complementa os agentes determinísticos com recall de injeção/broken-access
 * que padrão de string não pega. Read-only; `skipped` honesto quando o binário está
 * ausente (Windows/npx) — ausência ≠ seguro. Correções são só PROPOSTAS.
 */
export class SemgrepAgent implements SecurityAgent {
  name = 'SEMGREP Agent'
  category: AgentCategory = 'code'
  concurrency = 1
  // Timeout total (s) configurável — default 120s. Backstop do runCommand: se o
  // semgrep pendurar (Windows), o scan degrada para `skipped`, não trava.
  timeoutMs = Math.max(10, Number(process.env.FRACTA_SEMGREP_TIMEOUT ?? 120)) * 1000

  constructor(private readonly scan: SemgrepScanner = defaultSemgrepScan) {}

  async run(scope: ScanScope): Promise<Finding[]> {
    const repoPath = scope.target.repoPath
    if (!repoPath) {
      throw new SkippedCheck('sem repoPath — SEMGREP Agent precisa do repositório local')
    }
    const out = await this.scan(repoPath, this.timeoutMs)
    const { results, partial, nosem = [], ignoredPaths = [] } = Array.isArray(out) ? { results: out, partial: undefined } : out
    const findings = mapSemgrepFindings({ saas: scope.target.name, runId: scope.runId, results })
    const base = { runId: scope.runId, agent: this.name, category: this.category, camada: this.category }
    if (nosem.length) {
      const where = nosem.map(r => `${r.path}:${r.start.line} (${r.check_id})`)
      findings.push({
        ...base,
        // O id muda com a lista: aceitar as supressões de hoje não esconde as de amanhã.
        id: stableFindingId({ saas: scope.target.name, camada: 'code', rule: `semgrep-nosem:${where.join('|')}` }),
        // Não reprova: `nosemgrep` costuma ser falso positivo já revisado pelo projeto.
        severity: nosem.some(r => String(r.extra.severity).toUpperCase() !== 'INFO') ? 'medium' : 'low',
        title: `${nosem.length} achado(s) do semgrep ocultado(s) por comentário nosemgrep`,
        description: 'O próprio repositório pede para o semgrep ignorar estes trechos. Pode ser falso positivo já revisado ou um problema escondido; o Fracta não sabe distinguir.',
        evidence: list(where),
        recommendation: 'Confira cada trecho e remova o comentário `nosemgrep` dos que não tiverem justificativa.',
        createdAt: new Date(),
      })
    }
    if (ignoredPaths.length) {
      findings.push({
        ...base,
        id: stableFindingId({ saas: scope.target.name, camada: 'code', rule: 'semgrep-ignored-paths' }),
        severity: 'info',
        title: `${ignoredPaths.length} arquivo(s) fora da análise do semgrep por causa do .semgrepignore do repositório`,
        description: 'Estes arquivos não foram analisados pelo semgrep. Ausência de achado neles não significa que estão seguros.',
        evidence: list(ignoredPaths),
        recommendation: 'Confira se o `.semgrepignore` exclui só o que não vai para produção.',
        createdAt: new Date(),
      })
    }
    if (partial) {
      findings.push({
        ...base,
        id: stableFindingId({ saas: scope.target.name, camada: 'code', rule: 'semgrep-partial' }),
        severity: 'info',
        title: 'semgrep analisou o repositório só em parte',
        description: `Parte dos arquivos ou regras falhou (${partial}). Ausência de achado neles não significa que estão seguros.`,
        recommendation: 'Rode `semgrep scan` localmente para ver o que falhou.',
        createdAt: new Date(),
      })
    }
    return findings
  }
}
