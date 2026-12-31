import type { Finding } from '@fracta/core'

/** Amostra da home. A nota tem que bater com o grader para as falhas listadas: site-content.test.ts confere. */
export const SAMPLE_ROWS: Array<{ label: string; state: 'ok' | 'fail' | 'na'; note: string; severity?: Finding['severity'] }> = [
  { label: 'Conexão segura obrigatória', state: 'fail', note: 'ausente', severity: 'high' },
  { label: 'Arquivos não viram código', state: 'ok', note: 'protegido' },
  { label: 'Exibição em outros sites', state: 'ok', note: 'bloqueada' },
  { label: 'Proteção dos cookies', state: 'fail', note: 'incompleta', severity: 'low' },
  { label: 'Tecnologia do servidor', state: 'fail', note: 'exposta', severity: 'low' },
  { label: 'Política de Privacidade', state: 'na', note: 'não verificada' },
]

export const SAMPLE_GRADE = { grade: 'C', score: 74 } as const

export const CLI_DEMO_COMMAND = 'npx fractascan url https://example.com'

/**
 * Demonstração de /mcp: análise real de example.com (30/12/2026, regras 2026-12-30), escrita
 * pelo formatador de packages/cli/dist, sem as linhas de evidência e de correção. O teste
 * cli-demo confere cada linha contra o formatador e a nota contra o grader.
 */
export const CLI_DEMO = {
  header: 'Fracta · https://example.com/',
  grade: 'Nota E · 33/100',
  findings: [
    ['ALTO', 'Security header ausente: strict-transport-security'],
    ['MÉDIO', 'Security header ausente: x-content-type-options'],
    ['MÉDIO', 'Security header ausente: x-frame-options'],
    ['MÉDIO', 'Content-Security-Policy ausente'],
    ['MÉDIO', 'HTTP não redireciona para HTTPS'],
    ['BAIXO', 'Security header ausente: referrer-policy'],
    ['BAIXO', 'Security header ausente: permissions-policy'],
    ['INFO', 'Política de Privacidade não verificada: o HTML tem pouco texto (LGPD-lite, beta)'],
    ['INFO', 'Server header presente (informativo): server'],
  ],
} as const
