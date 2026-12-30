import type { Finding } from '@fracta/core'
import { isCspAbsent, isCspFinding } from '@fracta/agent-headers'
import { isHttpsProblem } from './https-check.js'
import type { ScanGrade } from './types.js'

const WEIGHT: Record<Finding['severity'], number> = {
  critical: 35, high: 20, medium: 10, low: 3, info: 0,
}
/**
 * Desconto de não ter CSP e teto da soma dos achados de CSP: um CSP incompleto nunca custa mais
 * que nenhum. São 11 pontos, e não os 10 de um medium, para que sem CSP a nota não chegue a A.
 */
const CSP_LOSS = 11
/** Sem HTTPS os outros headers não protegem ninguém: a nota não passa de E. */
const NO_HTTPS_MAX_SCORE = 39

const sum = (findings: Finding[]) => findings.reduce((s, f) => s + (WEIGHT[f.severity] ?? 0), 0)

/** Determinístico: 100 menos o peso de cada finding, clampado a [0,100], mapeado p/ letra. */
export function grade(findings: Finding[]): { grade: ScanGrade; score: number } {
  const csp = findings.filter(isCspFinding)
  const cspLost = csp.some(isCspAbsent) ? CSP_LOSS : Math.min(CSP_LOSS, sum(csp))
  const max = findings.some((f) => isHttpsProblem(f, 'no-https')) ? NO_HTTPS_MAX_SCORE : 100
  const score = Math.max(0, Math.min(max, 100 - cspLost - sum(findings.filter((f) => !isCspFinding(f)))))
  const grade: ScanGrade =
    score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : score >= 20 ? 'E' : 'F'
  return { grade, score }
}
