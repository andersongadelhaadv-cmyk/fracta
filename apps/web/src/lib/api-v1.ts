import type { PassiveScanResult, RateLimitResult } from '@fracta/web-scan'
import { sortBySeverity } from './grade-ui'
import { RATE_LIMIT, SITE_URL } from './config'

// Qualquer origem lê: a API é pública e não usa cookie. Nunca somar Allow-Credentials.
// Exceção registrada em configs/self.yaml pelo id do achado, que muda se esta linha mudar de lugar.
export const PUBLIC_CORS = { 'Access-Control-Allow-Origin': '*' }

/** Contrato público da API v1. Campo novo pode entrar; remover ou renomear exige v2. */
export interface ApiReport {
  id: string | null
  /** Endereço analisado, sem query string, fragmento nem credenciais. */
  url: string
  /** Página avaliada, quando o site redirecionou para outro host. */
  finalUrl: string | null
  verdict: 'ok' | 'inconclusive'
  grade: 'A' | 'B' | 'C' | 'D' | 'E' | 'F' | null
  score: number | null
  checks: Array<{ name: string; status: 'ok' | 'skipped' }>
  findings: Array<{
    id: string
    severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
    title: string
    description: string
    recommendation: string
    evidence: string | null
    references: string[]
  }>
  scannedAt: string
  engine: string | null
  reportUrl: string | null
}

export function toApiReport(result: PassiveScanResult, shareId: string | null): ApiReport {
  return {
    id: shareId,
    url: result.url,
    finalUrl: result.finalUrl ?? null,
    verdict: result.verdict,
    grade: result.grade,
    score: result.score,
    checks: result.checks.map(({ name, status }) => ({ name, status })),
    findings: sortBySeverity(result.findings).map((f) => ({
      id: f.id,
      severity: f.severity,
      title: f.title,
      description: f.description,
      recommendation: f.recommendation,
      evidence: f.evidence ?? null,
      references: f.references ?? [],
    })),
    scannedAt: result.scannedAt,
    engine: result.engine ?? null,
    reportUrl: shareId ? `${SITE_URL}/r/${shareId}` : null,
  }
}

export const API_HEADERS = {
  // CDN não pode guardar relatório além do prazo prometido na política.
  'Cache-Control': 'no-store',
  ...PUBLIC_CORS,
  'Access-Control-Expose-Headers': 'X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset, Retry-After',
}

export function quotaHeaders(quota?: RateLimitResult): Record<string, string> {
  if (!quota) return {}
  return {
    'X-RateLimit-Limit': String(RATE_LIMIT.limit),
    'X-RateLimit-Remaining': String(quota.remaining),
    'X-RateLimit-Reset': String(Math.ceil(quota.resetMs / 1000)),
  }
}

export function preflight(methods: string): Response {
  return new Response(null, {
    status: 204,
    headers: {
      ...API_HEADERS,
      'Access-Control-Allow-Methods': `${methods}, OPTIONS`,
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '86400',
    },
  })
}

export function apiError(status: number, code: string, message: string, headers: Record<string, string> = {}): Response {
  return Response.json({ error: { code, message } }, { status, headers: { ...API_HEADERS, ...headers } })
}

/** Sem isto o Next responde 405 vazio, sem CORS. */
export const methodNotAllowed = (allowed: string) => () =>
  apiError(405, 'method_not_allowed', `Método não permitido. Use ${allowed}.`, { Allow: `${allowed}, OPTIONS` })
