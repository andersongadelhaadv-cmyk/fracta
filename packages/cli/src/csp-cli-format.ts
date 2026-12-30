import type { CspCoverageReport } from '@fracta/verify'
import { clean } from './terminal.js'

/**
 * Formata o relatório de cobertura de CSP para o terminal — mesmo estilo do
 * comando `verify` (headline com ✅/⚠️ + lista de achados). Puro e testável;
 * o glue de browser fica no comando.
 */
export function formatCspCli(r: CspCoverageReport): string {
  if (r.verdict === 'inconclusive') {
    return `Cobertura de CSP de ${r.url}\n⚠️  INCONCLUSIVO (não carregou num browser real — ausência de violação ≠ CSP correta)`
  }
  const lines = [
    `Cobertura de CSP em runtime de ${r.url}`,
    `scripts: ${r.evidence.scriptsTotal} · violações capturadas: ${r.evidence.violations}`,
  ]
  lines.push(headline(r))
  for (const f of r.findings) lines.push(`- [${f.severity}] ${clean(f.title)}`)
  return lines.join('\n')
}

/** O ✅ exige PROVA de cobertura numa política que bloqueia; o resto diz o que falta. */
function headline(r: CspCoverageReport): string {
  const acionavel = r.findings.find(f => f.severity !== 'info')
  if (acionavel) return `⚠️  ${clean(acionavel.title)}`
  if (!r.evidence.cspHeader && r.evidence.cspReportOnlyHeader) {
    return '⚠️  CSP só em Report-Only: nenhum script é bloqueado'
  }
  if (r.findings.length === 0) {
    return '⚠️  Página sem política de script no header (sem CSP, script-src ou default-src): nada restringe os scripts'
  }
  const cobre = r.findings.some(f => f.title.startsWith('CSP cobre'))
  return cobre ? '✅ CSP cobre os scripts (verificado em runtime)' : `⚠️  ${clean(r.findings[0].title)}`
}

/** Inconclusivo ou achado acionável (não-info) → 1, para poder travar a CI. */
export function cspExitCode(r: CspCoverageReport): number {
  return r.verdict === 'inconclusive' || r.findings.some(f => f.severity !== 'info') ? 1 : 0
}
