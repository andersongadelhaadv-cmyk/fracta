import type { Finding } from '@fracta/core'

/** Amostra da home. A nota tem que bater com o grader para as falhas listadas: sample-report.test.ts confere. */
export const SAMPLE_ROWS: Array<{ label: string; state: 'ok' | 'fail' | 'na'; note: string; severity?: Finding['severity'] }> = [
  { label: 'strict-transport-security', state: 'fail', note: 'ausente', severity: 'high' },
  { label: 'x-content-type-options', state: 'ok', note: 'nosniff' },
  { label: 'x-frame-options', state: 'ok', note: 'SAMEORIGIN' },
  { label: 'set-cookie · Secure/HttpOnly', state: 'fail', note: 'sem flags', severity: 'low' },
  { label: 'x-powered-by', state: 'fail', note: 'Express exposto', severity: 'low' },
  { label: 'política de privacidade (LGPD-lite)', state: 'na', note: 'não verificado' },
]

export const SAMPLE_GRADE = { grade: 'C', score: 74 } as const
