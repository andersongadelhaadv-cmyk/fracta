import { createHash } from 'node:crypto'
import type { Regression } from './monitor.js'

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
