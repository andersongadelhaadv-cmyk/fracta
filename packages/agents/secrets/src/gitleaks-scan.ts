import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { SkippedCheck, runCommand, stableFindingId } from '@fracta/core'
import type { AgentCategory, Finding, ScanScope } from '@fracta/core'
import { GIT_ENV_RESET, isolateGit } from './isolated-git.js'

/**
 * Subconjunto dos campos do gitleaks que o agente pode tocar. `Secret` e `Match` existem no
 * JSON, mas ficam FORA do tipo: propagá-los recriaria o vazamento que estamos achando.
 */
export interface GitleaksFinding {
  RuleID?: string
  Description?: string
  File?: string
  StartLine?: number
  Commit?: string
  Date?: string
  Author?: string
}

export interface GitleaksResult {
  findings: GitleaksFinding[]
  /** Achados que a configuração do próprio repositório esconderia. */
  suppressed?: GitleaksFinding[]
  /** Por que o histórico pode não ter sido varrido por inteiro. */
  notes?: string[]
}

export type GitleaksScanner = (repoPath: string, timeoutMs: number) => Promise<GitleaksFinding[] | GitleaksResult>

export type GitleaksOutcome =
  | { kind: 'findings'; findings: GitleaksFinding[]; partial?: true; noCommits?: true }
  | { kind: 'skip'; reason: string }
  | { kind: 'error'; reason: string }

/** "Binário não encontrado", inclusive com o mojibake do cmd.exe pt-BR. */
function looksLikeMissingBinary(code: number | null, stderr: string): boolean {
  if (code === 127 || code === 9009) return true
  return /reconhecido|recognized|command not found|no such file|cannot find|n[ãa]o encontrad/i.test(stderr)
}

/**
 * gitleaks: 0 = limpo, 1 = vazamento OU falha do git no meio da varredura. Na falha ele grava
 * um relatório vazio e diz "partial scan" só no stderr: isso nunca pode virar "limpo".
 */
export function interpretGitleaks(input: { code: number | null; stderr: string; report: string | null }): GitleaksOutcome {
  const { code, stderr, report } = input
  // Relatório gravado = o binário existe; "no such file" no stderr então veio do git.
  if (report === null && looksLikeMissingBinary(code, stderr)) {
    return { kind: 'skip', reason: 'gitleaks não encontrado no PATH — não foi possível escanear segredos versionados' }
  }
  if (/unknown flag/i.test(stderr)) {
    return { kind: 'error', reason: 'versão do gitleaks antiga demais (sem --ignore-gitleaks-allow) — atualize o gitleaks' }
  }
  if (code !== 0 && code !== 1) return { kind: 'error', reason: `gitleaks saiu com código inesperado (${code ?? 'null'})` }

  const trimmed = (report ?? '').trim()
  const parsed: unknown = trimmed ? JSON.parse(trimmed) : []
  const findings = Array.isArray(parsed) ? parsed as GitleaksFinding[] : []
  // O 8.30 sai com 0 quando o git morre no meio e só repassa a mensagem dele.
  const partial = /partial scan|failed to scan|stderr is not empty|\[git\] (?:fatal|error):/i.test(stderr)
  if (findings.length === 0 && (code === 1 || partial)) {
    return { kind: 'error', reason: 'gitleaks não concluiu a varredura do histórico — resultado inconclusivo, não tratado como "limpo"' }
  }
  return {
    kind: 'findings', findings,
    ...(partial ? { partial: true as const } : {}),
    ...(/(?<!\d)0 commits scanned/.test(stderr) ? { noCommits: true as const } : {}),
  }
}

const keyOf = (f: GitleaksFinding): string => [f.Commit, f.File, f.RuleID, f.StartLine].join('|')

/**
 * Varre o histórico a partir de um repositório isolado (ver `isolateGit`), sem a configuração
 * do alvo. Se há achado ou regra própria, varre de novo COM ela: a diferença é o que o
 * repositório mandou esconder, e vai para o relatório em vez de sumir.
 */
export const defaultGitleaksScan: GitleaksScanner = async (repoPath, timeoutMs) => {
  const deadline = Date.now() + timeoutMs
  const root = resolve(repoPath)
  const dir = await mkdtemp(join(tmpdir(), 'fracta-gitleaks-'))
  try {
    const source = join(dir, 'repo')
    await mkdir(source)
    const git = await isolateGit(root, source)

    const run = async (name: string, extra: string[], ms: number): Promise<GitleaksOutcome> => {
      const reportPath = join(dir, name)
      // cwd: o gitleaks lê .gitleaksignore da pasta atual, que pode ser o alvo.
      const { code, stderr } = await runCommand('gitleaks', [
        'detect', '--source', source, '--no-banner', '--report-format', 'json', '--report-path', reportPath, ...extra,
      ], { cwd: dir, timeoutMs: ms, env: GIT_ENV_RESET }).catch((err: NodeJS.ErrnoException) => {
        if (err.code === 'ENOENT') return { code: 127, stderr: '' }
        throw err
      })
      return interpretGitleaks({ code, stderr, report: await readFile(reportPath, 'utf8').catch(() => null) })
    }

    const raw = await run('tudo.json', ['--ignore-gitleaks-allow'], timeoutMs)
    if (raw.kind === 'skip') throw new SkippedCheck(raw.reason, true)
    if (raw.kind === 'error') {
      if (git.partialClone) throw new SkippedCheck('clone parcial: falta conteúdo do histórico nesta máquina — rode num clone completo', true)
      throw new Error(raw.reason)
    }

    const notes = [
      ...(git.shallow ? ['clone raso: commits anteriores ao corte não estão nesta máquina'] : []),
      ...(raw.partial ? ['o git falhou no meio da leitura do histórico'] : []),
      ...(raw.noCommits ? ['nenhum commit encontrado: não havia histórico para ler'] : []),
    ]
    const config = join(root, '.gitleaks.toml')
    const ignore = join(root, '.gitleaksignore')
    // Folga para o prazo do agente, que descartaria também o que já foi achado.
    const left = deadline - Date.now() - 5_000
    if ((raw.findings.length === 0 && !existsSync(config)) || left < 1_000) return { findings: raw.findings, notes }

    const own = await run('alvo.json', [
      ...(existsSync(config) ? ['--config', config] : []),
      ...(existsSync(ignore) ? ['--gitleaks-ignore-path', ignore] : []),
    ], left).catch(() => null)
    // Configuração inválida ou lenta não suprime nada.
    if (own?.kind !== 'findings' || own.partial) return { findings: raw.findings, notes }

    const kept = new Set(own.findings.map(keyOf))
    const known = new Set(raw.findings.map(keyOf))
    return {
      findings: [...raw.findings.filter(f => kept.has(keyOf(f))), ...own.findings.filter(f => !known.has(keyOf(f)))],
      suppressed: raw.findings.filter(f => !kept.has(keyOf(f))),
      notes,
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

/** Achados sobre a própria varredura: o que o alvo escondeu e o que não deu para ler. */
export function scanCaveats(scope: ScanScope, agent: string, result: GitleaksResult): Finding[] {
  const category: AgentCategory = 'secrets'
  const base = { runId: scope.runId, agent, category, camada: category, createdAt: new Date() }
  const id = (rule: string): string => stableFindingId({ saas: scope.target.name, camada: category, rule, location: 'gitleaks' })
  const { suppressed = [], notes = [] } = result
  const out: Finding[] = []
  if (suppressed.length) {
    const where = suppressed.map(f => `${f.File}:${f.StartLine} (${f.RuleID}, commit ${(f.Commit ?? '').slice(0, 8) || '?'})`)
    out.push({
      ...base,
      // O id muda com a lista: aceitar as supressões de hoje não esconde as de amanhã.
      id: id(`gitleaks-suppressed:${suppressed.map(keyOf).join('||')}`),
      // Não reprova: a exceção costuma ser falso positivo já revisado pelo projeto.
      severity: 'medium',
      title: `${suppressed.length} possível(is) segredo(s) ocultado(s) pela configuração do próprio repositório`,
      description: 'O gitleaks acha estes trechos, mas o repositório manda ignorá-los (.gitleaks.toml, .gitleaksignore ou comentário gitleaks:allow). Pode ser falso positivo já revisado ou um segredo escondido; o Fracta não sabe distinguir. Os valores são omitidos.',
      evidence: where.slice(0, 20).join('; ') + (where.length > 20 ? `; e mais ${where.length - 20}` : ''),
      recommendation: 'Confira cada item. Se for credencial real, revogue no provedor e tire a exceção.',
    })
  }
  if (notes.length) {
    out.push({
      ...base,
      id: id('gitleaks-partial-history'),
      severity: 'info',
      title: 'Histórico git varrido só em parte',
      description: `A ausência de segredo na parte não lida não significa que ela está limpa (${notes.join('; ')}).`,
      evidence: notes.join('; '),
      recommendation: notes.every(n => n.startsWith('nenhum commit'))
        ? 'Confira se a pasta é a raiz do repositório e se ele já tem commits.'
        : 'Rode num clone completo (`git fetch --unshallow` ou `fetch-depth: 0` no CI).',
    })
  }
  return out
}
