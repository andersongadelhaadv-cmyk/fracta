import type { Finding } from '@fracta/core'

/**
 * Versão das regras de detecção. SUBA ao mudar regra, peso ou severidade: o monitor não
 * compara scans de versões diferentes, senão o assinante recebe "seu site piorou" quando
 * quem mudou foi o Fracta.
 */
export const ENGINE_VERSION = '2026-12-30'

export type ScanGrade = 'A' | 'B' | 'C' | 'D' | 'E' | 'F'

/** Veredito honesto: 'ok' = alvo exercido; 'inconclusive' = inacessível (ausência ≠ seguro). */
export type ScanVerdict = 'ok' | 'inconclusive'

/** Status de um check individual — transparência sobre o que rodou (ou não). */
export interface ScanCheck {
  name: string
  status: 'ok' | 'skipped'
}

/** Etapas do scan, na ordem em que fazem sentido para quem acompanha. */
export const SCAN_STAGES = ['address', 'page', 'headers', 'https', 'cookies-lgpd', 'email-dns'] as const
export type ScanStage = (typeof SCAN_STAGES)[number]

/**
 * O que aconteceu de fato com uma etapa. `partial` = parte dela não respondeu (ex.: certificado
 * conferido, porta 80 muda). `skipped` = não foi verificada, o que não quer dizer que está bem.
 */
export interface ScanProgress {
  stage: ScanStage
  status: 'running' | 'done' | 'partial' | 'skipped'
}

export interface PassiveScanResult {
  url: string
  findings: Finding[]
  /** null quando inconclusivo: NUNCA marcamos 'F' num alvo que não conseguimos avaliar. */
  grade: ScanGrade | null
  /** null quando inconclusivo. 0–100 caso contrário. */
  score: number | null
  verdict: ScanVerdict
  /** Quais checks rodaram — um check pulado NÃO vira "seguro". */
  checks: ScanCheck[]
  scannedAt: string // ISO
  /** Página avaliada, quando o site redirecionou para outro host. */
  finalUrl?: string
  /** Versão das regras. Ausente em scans antigos. */
  engine?: string
  /** Só no scan que gerou alerta de certificado: o último scan com nota antes dele. */
  previousScanId?: string
}

/** Erro tipado de validação SSRF — a URL foi recusada antes de qualquer fetch. */
export class SsrfError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SsrfError'
  }
}
