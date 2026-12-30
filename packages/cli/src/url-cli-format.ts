import type { Finding, Severity } from '@fracta/core'
import type { PassiveScanResult } from '@fracta/web-scan'
import { block, clean } from './terminal.js'

const LABEL: Record<Severity, string> = { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO', info: 'INFO' }
const ORDER = Object.keys(LABEL) as Severity[]
const COLOR: Record<Severity, number> = { critical: 31, high: 31, medium: 33, low: 36, info: 90 }

const bySeverity = (findings: Finding[]) => [...findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity))

/** Relatório do comando `url` para o terminal. Puro e testável. */
export function formatUrlCli(r: PassiveScanResult, opts: { color?: boolean } = {}): string {
  const paint = (code: number, s: string) => (opts.color ? `\x1b[${code}m${s}\x1b[0m` : s)
  const skipped = r.checks.filter((c) => c.status === 'skipped').map((c) => c.name)

  const lines = [
    `Fracta · ${clean(r.url)}`,
    ...(r.finalUrl ? [`redirecionou para ${clean(r.finalUrl)}${r.grade ? `: a nota é da página desse host, não de ${clean(new URL(r.url).host)}` : ''}`] : []),
    '',
    r.grade
      ? paint(1, `Nota ${r.grade} · ${r.score}/100`)
      : paint(33, 'INCONCLUSIVO · não foi possível avaliar o site (não significa que ele é seguro)'),
    '',
  ]
  for (const f of bySeverity(r.findings)) {
    lines.push(`${paint(COLOR[f.severity], LABEL[f.severity].padEnd(8))} ${clean(f.title)}`)
    if (f.evidence) lines.push(`         ${clean(f.evidence)}`)
    if (f.severity !== 'info') lines.push(paint(90, block(f.recommendation)))
  }
  if (r.grade && r.findings.length === 0) lines.push('Nenhum achado nos checks passivos.')
  if (skipped.length > 0) lines.push('', `Não verificado: ${skipped.join(', ')}`)
  return lines.join('\n')
}

/** `--json`: mesmos campos da API v1, sem os que só existem no relatório publicado. */
export function urlJson(r: PassiveScanResult): string {
  return JSON.stringify({
    url: r.url,
    finalUrl: r.finalUrl ?? null,
    verdict: r.verdict,
    grade: r.grade,
    score: r.score,
    checks: r.checks,
    findings: bySeverity(r.findings).map((f) => ({
      id: f.id,
      severity: f.severity,
      title: f.title,
      description: f.description,
      recommendation: f.recommendation,
      evidence: f.evidence ?? null,
      references: f.references ?? [],
    })),
    scannedAt: r.scannedAt,
    engine: r.engine ?? null,
  }, null, 2)
}

/** Mesma régua do `scan`: inconclusivo reprova; achado de confiança baixa avisa, não reprova. */
export function urlExitCode(r: PassiveScanResult, failOn: Severity[]): number {
  return r.verdict === 'inconclusive' || r.findings.some((f) => f.confidence !== 'low' && failOn.includes(f.severity)) ? 1 : 0
}
