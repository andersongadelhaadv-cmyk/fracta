import type { AuditReport } from '@fracta/core'
import { sastConfidenceSummary } from './sast-format.js'
import { oneLine, untrustedBlock } from './untrusted.js'

/** Status + checks que não rodaram: sem isto o cliente lê "PASSOU" sem saber o que ficou de fora. */
export function statusText(report: AuditReport): string {
  const naoRodaram = report.checks.filter(c => c.status !== 'ok')
  const status = report.verdict === 'inconclusive'
    ? 'INCONCLUSIVO (ausência de achados ≠ seguro)'
    : report.passed
      ? (naoRodaram.some(c => c.degraded) ? 'PASSOU COM RESSALVAS' : 'PASSOU')
      : 'FALHOU'
  if (naoRodaram.length === 0) return `Status: ${status}.`
  const lista = naoRodaram.map(c => `- ${c.agent} (${c.status === 'error' ? 'erro' : 'pulado'}): ${oneLine(c.motivo ?? 'sem motivo registrado', 200)}`)
  return `Status: ${status}.\nChecks que NÃO rodaram (não verificado ≠ seguro). ${untrustedBlock(lista.join('\n'))}`
}

/** Resumo de um scan para a resposta da ferramenta. Suprimidos não contam como achado confirmado. */
export function scanSummary(report: AuditReport): string {
  return `${sastConfidenceSummary(report.findings.filter(f => f.status !== 'suppressed'))}. ${statusText(report)}`
}
