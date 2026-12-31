import 'server-only'
import type { Finding } from '@fracta/core'
import { ENGINE_VERSION, grade, type PassiveScanResult } from '@fracta/web-scan'
import { MAX_FIXES, byPriority, summarize, toFixItem, type FixPlan, type ReportSummary } from './report-summary'

/** Todos os grupos de 1 a `max` itens, dos menores aos maiores e, no mesmo tamanho, na ordem recebida. */
function* groups(items: Finding[], max: number): Generator<Finding[]> {
  function* pick(size: number, from: number): Generator<Finding[]> {
    if (size === 0) { yield []; return }
    for (let i = from; i <= items.length - size; i++) {
      for (const rest of pick(size - 1, i + 1)) yield [items[i], ...rest]
    }
  }
  for (let size = 1; size <= Math.min(max, items.length); size++) yield* pick(size, 0)
}

/**
 * Tira os achados e recalcula a nota com o próprio grader. Testa os grupos inteiros, e não item
 * por item, porque a nota tem tetos (sem HTTPS não passa de E; CSP desconta no máximo 11): às
 * vezes o ganho só aparece com duas correções juntas. Só troca de grupo se a nota subir, então
 * nenhum item entra sem contribuir e o empate fica com o mais grave.
 */
/** O custo cresce ao cubo. Nenhum site real chega perto; acima disto, só a ordem por gravidade. */
const MAX_SIMULATED = 40

function planFixes(result: PassiveScanResult, pending: Finding[]): FixPlan {
  const base = { pending: pending.length }
  const gravest = pending.slice(0, MAX_FIXES).map(toFixItem)
  const now = grade(result.findings)
  if (result.engine !== ENGINE_VERSION || now.score !== result.score) return { ...base, kind: 'old-rules', fixes: gravest }

  if (pending.length > MAX_SIMULATED) return { ...base, kind: 'severity', fixes: gravest }

  const without = (group: Finding[]) => grade(result.findings.filter((f) => !group.includes(f)))
  let best: { group: Finding[]; grade: ReturnType<typeof grade> } = { group: [], grade: now }
  for (const group of groups(pending, MAX_FIXES)) {
    const after = without(group)
    if (after.score > best.grade.score) best = { group, grade: after }
  }
  if (best.group.length === 0) return { ...base, kind: 'floor', fixes: gravest }

  const gain = best.grade.score - now.score
  const alone = best.group.map((f) => without([f]).score - now.score)
  const adds = alone.reduce((a, b) => a + b, 0) === gain
  return {
    ...base,
    kind: 'best',
    fixes: best.group.map((f, i) => ({ ...toFixItem(f), ...(adds ? { gain: alone[i] } : {}) })),
    after: { ...best.grade, gain },
  }
}

/** Resumo completo, com a simulação da nota. Fica no servidor para não levar o motor ao navegador. */
export function withFixPlan(result: PassiveScanResult): ReportSummary {
  const summary = summarize(result)
  if (!result.grade || !summary.plan) return summary
  return { ...summary, plan: planFixes(result, byPriority(result.findings)) }
}
