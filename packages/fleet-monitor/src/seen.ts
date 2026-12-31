import { createHash } from 'node:crypto'
import { baselineNotices, diffAgainstBaseline, loweredByRebase, type Baseline, type DomainResult, type Regression } from './monitor.js'

/** Marca de uma piora, sem site nem nota à vista: o arquivo vive num repositório público. */
export const markOf = (r: Regression): string =>
  createHash('sha256').update([r.domain, r.kind, r.before, r.after].join('|')).digest('hex').slice(0, 16)

/**
 * Separa a piora nova da já avisada. A lista nova guarda só o que continua ruim: um site que
 * melhora e piora de novo volta a avisar.
 */
export function newSince(regressions: Regression[], seen: string[]): { fresh: Regression[]; seen: string[] } {
  const known = new Set(seen)
  return { fresh: regressions.filter((r) => !known.has(markOf(r))), seen: regressions.map(markOf).sort() }
}

export interface PrivateStatus {
  /** Linha para o log público: só contagens. */
  summary: string
  /** Motivo para falhar o job, também sem site nem nota. Vazio = nada novo. */
  alert: string
  seen: string[]
}

/** O que pode sair num log público, e se há motivo para avisar o dono. */
export function privateStatus(results: DomainResult[], baseline: Baseline, seen: string[]): PrivateStatus {
  const regressions = diffAgainstBaseline(results, baseline)
  const { fresh, seen: next } = newSince(regressions, seen)
  const lowered = loweredByRebase(results, baseline).length
  const notCompared = baselineNotices(results, baseline).length
  const down = results.filter((r) => r.grade === null).length
  const reasons = [
    ...(fresh.length ? [`${fresh.length} site(s) com piora nova`] : []),
    ...(lowered ? [`${lowered} site(s) com nota menor depois de mudança nas regras ou nos checks`] : []),
    // Repete toda semana de propósito: sem ler a maioria, o monitor está cego.
    ...(down * 2 > results.length ? [`${down} de ${results.length} sites não puderam ser lidos`] : []),
  ]
  return {
    summary: `${results.length} sites; ${regressions.length} com piora (${fresh.length} nova), ${down} sem leitura, ${notCompared} com referência refeita ou mantida.`,
    alert: reasons.join('; '),
    seen: next,
  }
}
