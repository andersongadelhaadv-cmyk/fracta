import type { VerifyReport } from '@fracta/verify'
import { clean } from './terminal.js'

/** Formata o `verify` (consentimento/trackers) para o terminal. Puro e testável. */
export function formatVerifyCli(r: VerifyReport): string {
  if (r.verdict === 'inconclusive') {
    return `Verificação em runtime de ${r.url}\n⚠️  INCONCLUSIVO (não carregou num browser real — ausência de tracker ≠ conforme)`
  }
  return [
    `Verificação em runtime de ${r.url}`,
    r.evidence.firedBeforeInteraction
      ? `⚠️  trackers dispararam ANTES do consentimento: ${r.evidence.trackers.map(t => t.name).join(', ')}`
      : '✅ nenhum tracker disparou antes do consentimento',
    `CMP: ${r.evidence.cmp.detected ? r.evidence.cmp.vendor : 'não detectado'}`,
    ...r.findings.map(f => `- [${f.severity}] ${clean(f.title)}`),
  ].join('\n')
}

/** Inconclusivo não é sucesso: sai 1. Tracker observado segue saindo 0 (relatório informativo). */
export function verifyExitCode(r: VerifyReport): number {
  return r.verdict === 'inconclusive' ? 1 : 0
}
