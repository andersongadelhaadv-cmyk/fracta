import type { Finding, Severity } from '@fracta/core'
import type { PassiveScanResult } from '@fracta/web-scan'

const LABEL: Record<Severity, string> = { critical: 'CRÍTICO', high: 'ALTO', medium: 'MÉDIO', low: 'BAIXO', info: 'INFO' }
const ORDER = Object.keys(LABEL) as Severity[]
const COLOR: Record<Severity, number> = { critical: 31, high: 31, medium: 33, low: 36, info: 90 }

// Cookie, header e título vêm do site analisado: sem isto, um \x1b reescreve o terminal de quem roda.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]+/g
const clean = (s: string, max = 200) => {
  const line = s.replace(CONTROL, ' ').trim()
  return line.length > max ? `${line.slice(0, max)}…` : line
}

/** Correção pode ser um trecho de código: mantém as linhas, limpas e recuadas. */
const block = (s: string) => {
  const lines = s.trim().split(/\r?\n/).map((l) => /^\s*/.exec(l)![0].replace(CONTROL, '') + clean(l, 400))
  return lines.map((l, i) => `         ${i === 0 ? '→' : ' '} ${l}`.trimEnd()).join('\n')
}

const bySeverity = (findings: Finding[]) => [...findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity))

/** Relatório do comando `url` para o terminal. Puro e testável. */
export function formatUrlCli(r: PassiveScanResult, opts: { color?: boolean } = {}): string {
  const paint = (code: number, s: string) => (opts.color ? `\x1b[${code}m${s}\x1b[0m` : s)
  const skipped = r.checks.filter((c) => c.status === 'skipped').map((c) => c.name)

  const lines = [
    `Fracta · ${clean(r.url)}`,
    ...(r.finalUrl ? [`redirecionou para ${clean(r.finalUrl)}`] : []),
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
