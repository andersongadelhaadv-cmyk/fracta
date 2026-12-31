import { ENGINE_VERSION, PassiveScanner } from '@fracta/web-scan'
import type { PassiveScanResult, ScanGrade, ScanVerdict } from '@fracta/web-scan'
import { FLEET, type FleetTarget } from './fleet.js'

export interface DomainResult {
  domain: string
  label: string
  grade: ScanGrade | null
  score: number | null
  verdict: ScanVerdict
  scannedAt: string
  /** Versão das regras do scan. Ausente em entradas antigas do baseline. */
  engine?: string
  /** Checks que rodaram. */
  checks?: string[]
}

export type BaselineEntry = Omit<DomainResult, 'domain' | 'label'>
/** Mapa liso: cada chave é um domínio. Metadado vai DENTRO da entrada, nunca na raiz. */
export type Baseline = Record<string, BaselineEntry>

export type RegressionKind = 'grade-drop' | 'went-inconclusive'

export interface Regression {
  domain: string
  label: string
  kind: RegressionKind
  before: string
  after: string
}

/** A é melhor (rank maior). Drop = rank atual < rank do baseline. */
const RANK: Record<ScanGrade, number> = { A: 6, B: 5, C: 4, D: 3, E: 2, F: 1 }

const toEntry = ({ grade, score, verdict, scannedAt, engine, checks }: DomainResult): BaselineEntry =>
  ({ grade, score, verdict, scannedAt, engine, checks })

/**
 * O que fazer com a referência de um alvo:
 *  - update: igual ou melhor, a catraca sobe.
 *  - regressed: piorou de verdade; mantém a referência boa e alerta.
 *  - rebase: as notas não são comparáveis (regras ou checks diferentes); refaz a referência e avisa.
 *  - keep: o scan atual não serve de referência (parcial).
 */
type Outcome = 'update' | 'regressed' | 'rebase' | 'keep'

function compare(r: DomainResult, base: BaselineEntry | undefined): Outcome {
  if (!base) return 'update'
  const sameEngine = r.engine === base.engine
  if (r.grade === null) return base.verdict !== 'ok' ? 'update' : 'regressed'
  if (base.grade === null) return 'update'
  if (!sameEngine) return 'rebase'
  const extra = (r.checks ?? []).some((c) => !base.checks?.includes(c))
  const partial = (base.checks ?? []).some((c) => !r.checks?.includes(c))
  if (RANK[r.grade] < RANK[base.grade]) {
    // Com menos checks e nota menor, a queda é real; com checks a mais, pode vir só deles.
    return !extra ? 'regressed' : partial ? 'keep' : 'rebase'
  }
  return partial ? 'keep' : 'update'
}

/**
 * Detecta regressões comparando o scan atual com o baseline (último estado conhecido).
 * PURA (sem rede) — testável. Duas classes de alerta:
 *  - grade-drop: a nota A–F piorou (ex.: A → C).
 *  - went-inconclusive: um alvo que avaliávamos ('ok') ficou inacessível ('inconclusive').
 * Melhora de nota NÃO é regressão, nem nota medida com outra régua. Alvo novo é ignorado aqui.
 */
export function diffAgainstBaseline(results: DomainResult[], baseline: Baseline): Regression[] {
  return results.filter((r) => compare(r, baseline[r.domain]) === 'regressed').map((r) => {
    const { domain, label } = r
    return r.grade
      ? { domain, label, kind: 'grade-drop', before: baseline[domain].grade!, after: r.grade }
      : { domain, label, kind: 'went-inconclusive', before: 'avaliado', after: 'inacessível' }
  })
}

/** Alvos em que a comparação não foi feita, para o resumo: silêncio pareceria "sem regressão". */
export function baselineNotices(results: DomainResult[], baseline: Baseline): string[] {
  return results.flatMap((r) => {
    const base = baseline[r.domain]
    const outcome = compare(r, base)
    const why = base?.engine !== r.engine ? 'as regras do Fracta mudaram' : 'o conjunto de checks mudou'
    if (outcome === 'rebase') return [`${r.label} (${r.domain}): referência refeita, ${why} (${base.grade} → ${r.grade})`]
    if (outcome === 'keep') return [`${r.label} (${r.domain}): scan parcial, referência anterior mantida`]
    return []
  })
}

/**
 * Alvos cuja referência foi refeita para uma nota MENOR. Não dá para afirmar piora (a régua mudou),
 * mas a nota antiga some do baseline nesta rodada: é a única chance de avisar.
 */
export function loweredByRebase(results: DomainResult[], baseline: Baseline): DomainResult[] {
  return results.filter((r) => {
    const base = baseline[r.domain]
    return compare(r, base) === 'rebase' && RANK[r.grade!] < RANK[base.grade!]
  })
}

export function resultsToBaseline(results: DomainResult[]): Baseline {
  return Object.fromEntries(results.map((r) => [r.domain, toEntry(r)]))
}

/**
 * Baseline com CATRACA: só grava o alvo que NÃO regrediu.
 *
 * O baseline era sobrescrito com o estado ATUAL a cada run ("alerta em transição").
 * Efeito colateral grave: um alvo que caía A→C abria a issue no dia 1, mas o C era
 * gravado como o novo baseline — no dia 2 a comparação virava C-vs-C ("sem regressão")
 * e o alarme NUNCA MAIS tocava. A degradação era LAVADA para dentro do baseline, e a
 * frota ficou 7/16 degradada (2 alvos em D) em silêncio por dias.
 *
 * Segurando o último estado BOM, a regressão continua sendo detectada a cada run até
 * alguém de fato consertar — e a catraca só sobe quando o alvo melhora. É o oposto de
 * inventar verde, que é a razão de existir deste projeto.
 */
export function ratchetBaseline(results: DomainResult[], baseline: Baseline): Baseline {
  const next: Baseline = { ...baseline }
  for (const r of results) {
    const outcome = compare(r, baseline[r.domain])
    if (outcome === 'update' || outcome === 'rebase') next[r.domain] = toEntry(r)
  }
  return next
}

/** Pool de concorrência simples — educado com os alvos e rápido o bastante. */
async function pool<T, R>(items: T[], n: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length)
  let i = 0
  async function worker(): Promise<void> {
    while (i < items.length) {
      const idx = i++
      out[idx] = await fn(items[idx])
    }
  }
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker))
  return out
}

const ranChecks = (r: PassiveScanResult): string[] => r.checks.filter((c) => c.status === 'ok').map((c) => c.name)

/** Scaneia a frota passivamente. Falha de um alvo vira 'inconclusive' (nunca derruba o lote). */
export async function scanFleet(targets: FleetTarget[] = FLEET, concurrency = 4): Promise<DomainResult[]> {
  return pool(targets, concurrency, async ({ domain, label }) => {
    try {
      const r = await new PassiveScanner().scan(domain)
      return { domain, label, grade: r.grade, score: r.score, verdict: r.verdict, scannedAt: r.scannedAt, engine: r.engine, checks: ranChecks(r) }
    } catch {
      return { domain, label, grade: null, score: null, verdict: 'inconclusive', scannedAt: new Date().toISOString(), engine: ENGINE_VERSION, checks: [] }
    }
  })
}
