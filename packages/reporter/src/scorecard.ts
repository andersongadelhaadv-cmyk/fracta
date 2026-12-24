import type { CheckResult, Finding, Severity } from '@fracta/core'

/** OWASP Top 10 2021 — o framework canônico que clientes conhecem. */
const OWASP_2021: Array<{ id: string; name: string }> = [
  { id: 'A01', name: 'Broken Access Control' },
  { id: 'A02', name: 'Cryptographic Failures' },
  { id: 'A03', name: 'Injection' },
  { id: 'A04', name: 'Insecure Design' },
  { id: 'A05', name: 'Security Misconfiguration' },
  { id: 'A06', name: 'Vulnerable and Outdated Components' },
  { id: 'A07', name: 'Identification and Authentication Failures' },
  { id: 'A08', name: 'Software and Data Integrity Failures' },
  { id: 'A09', name: 'Security Logging and Monitoring Failures' },
  { id: 'A10', name: 'Server-Side Request Forgery' },
]

/** CWE → OWASP 2021 (curado para os CWEs que o Fracta de fato emite). */
const CWE_TO_OWASP: Record<string, string> = {
  '639': 'A01', '285': 'A01', '200': 'A01', '352': 'A01', '862': 'A01', '284': 'A01',
  '347': 'A02', '311': 'A02', '319': 'A02',
  '79': 'A03', '89': 'A03', '94': 'A03', '78': 'A03', '77': 'A03',
  '362': 'A04',
  '16': 'A05', '693': 'A05', '942': 'A05',
  '345': 'A08',
  '208': 'A07', '287': 'A07', '307': 'A07', '798': 'A07',
  '918': 'A10',
}

/** OWASP API Security 2023 (códigos 0xaN nas URLs) → Top 10 2021. */
const APICAT_TO_OWASP: Record<string, string> = {
  '0xa1': 'A01', '0xa3': 'A01', '0xa5': 'A01',
  '0xa2': 'A07',
}

/**
 * Agentes cujos achados não trazem CWE: categoria pelo título da regra (a primeira que
 * casa vence). HSTS é o controle de transporte citado na A02; cabeçalho ausente, CORS
 * aberto e serviço exposto são A05; credencial versionada é A07 (CWE-798).
 */
const AGENT_RULES: Record<string, Array<[RegExp, string]>> = {
  'HEADERS Agent': [[/strict-transport-security/i, 'A02'], [/./, 'A05']],
  'SECRETS Agent': [[/^Sem \.env\.example/i, 'A05'], [/./, 'A07']],
  'INFRA Agent': [[/SSH permite autenticação por senha/i, 'A07'], [/./, 'A05']],
}

/**
 * Agentes que de fato testam cada categoria. A09 não tem check: nunca pode sair verde.
 * STRIPE Agent e as skills ficam de fora porque terminam `ok` sem testar nada quando o
 * alvo não usa aquela stack; os achados deles entram na contagem do mesmo jeito.
 */
const COVERAGE: Record<string, string[]> = {
  A01: ['IDOR Agent', 'TENANT Agent', 'STACK Agent', 'SEMGREP Agent'],
  A02: ['HEADERS Agent', 'SEMGREP Agent'],
  A03: ['STACK Agent', 'SEMGREP Agent'],
  A04: ['RACE Agent'],
  A05: ['HEADERS Agent', 'INFRA Agent', 'STACK Agent'],
  A06: ['DEPENDENCIES Agent'],
  A07: ['AUTH Agent', 'SECRETS Agent', 'STACK Agent'],
  A08: ['SEMGREP Agent'],
  A09: [],
  A10: ['SEMGREP Agent'],
}

/** Aviso que o próprio agente emite, como `info`, quando terminou `ok` sem testar de fato. */
function isNotMeasuredNotice(f: Finding): boolean {
  return f.severity === 'info' &&
    /não configurad[ao]|não testado|NÃO foram escaneados|inconclusivo|pula testes/i.test(f.title)
}

const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }

/**
 * Classifica UM finding numa categoria OWASP 2021 (ou LGPD/unclassified) por
 * SINAIS EXPLÍCITOS — token A0X:2021, CWE mapeado, código OWASP-API, ou categoria
 * de agente de alta confiança (deps→A06, compliance→LGPD). Nunca chuta: sem sinal
 * confiável → 'unclassified' (honestidade > cobertura fake).
 */
export function classifyOwasp(finding: Finding): string {
  // Antes dos CWEs: o CWE citado num advisory é do defeito DENTRO do pacote.
  if (finding.category === 'deps') return 'A06'

  const hay = [finding.title, finding.description, ...(finding.references ?? [])].join(' ')

  const explicit = hay.match(/\bA(\d{2}):2021\b/i)
  if (explicit) return `A${explicit[1]}`

  const cwe = hay.match(/(?:CWE-|definitions\/)(\d+)/i)
  if (cwe && CWE_TO_OWASP[cwe[1]]) return CWE_TO_OWASP[cwe[1]]

  const api = hay.match(/0xa[0-9]/i)
  if (api && APICAT_TO_OWASP[api[0].toLowerCase()]) return APICAT_TO_OWASP[api[0].toLowerCase()]

  const rule = AGENT_RULES[finding.agent]?.find(([re]) => re.test(finding.title))
  if (rule) return rule[1]

  if (finding.category === 'compliance') return 'LGPD'

  return 'unclassified'
}

export interface ScorecardRow {
  id: string
  name: string
  count: number
  maxSeverity: Severity | 'none'
  /** `false` = nenhum check desta categoria rodou: zero achados não quer dizer nada. */
  verified: boolean
  /** Checks da categoria que não rodaram, embora outro tenha rodado (cobertura parcial). */
  notRun: string[]
}

const EXTRA_NAMES: Record<string, string> = {
  LGPD: 'Privacidade / LGPD (fora do OWASP Top 10)',
  unclassified: 'Não classificado',
}

/**
 * Rollup dos findings por categoria OWASP 2021 → um scorecard de postura ("limpo
 * em 7, exposto em 3"). Mostra SEMPRE as 10 categorias (cobertura visível, mesmo
 * as limpas); LGPD e "não classificado" só aparecem quando têm achados.
 * Suprimidos ficam fora. Sem `checks`, nenhuma categoria vazia conta como verificada.
 */
export function buildScorecard(allFindings: Finding[], checks: CheckResult[] = []): ScorecardRow[] {
  const naoMedido = new Set(allFindings.filter(isNotMeasuredNotice).map(f => f.agent))
  const findings = allFindings.filter(f => f.status !== 'suppressed' && !isNotMeasuredNotice(f))
  const ran = new Set(checks.filter(c => c.status === 'ok' && !naoMedido.has(c.agent)).map(c => c.agent))
  const attempted = new Set(checks.map(c => c.agent))
  const acc = new Map<string, { count: number; rank: number }>()
  for (const cat of OWASP_2021) acc.set(cat.id, { count: 0, rank: -1 })

  for (const f of findings) {
    const id = classifyOwasp(f)
    const cur = acc.get(id) ?? { count: 0, rank: -1 }
    cur.count += 1
    cur.rank = Math.max(cur.rank, SEV_RANK[f.severity])
    acc.set(id, cur)
  }

  const rankToSev = (r: number): Severity | 'none' =>
    r < 0 ? 'none' : (['info', 'low', 'medium', 'high', 'critical'][r] as Severity)

  const rows: ScorecardRow[] = OWASP_2021.map(cat => {
    const a = acc.get(cat.id)!
    const covering = COVERAGE[cat.id]
    const verified = covering.some(n => ran.has(n))
    return {
      id: cat.id, name: cat.name, count: a.count, maxSeverity: rankToSev(a.rank),
      verified,
      notRun: verified ? covering.filter(n => attempted.has(n) && !ran.has(n)) : [],
    }
  })

  for (const id of ['LGPD', 'unclassified']) {
    const a = acc.get(id)
    if (a && a.count > 0) rows.push({ id, name: EXTRA_NAMES[id], count: a.count, maxSeverity: rankToSev(a.rank), verified: true, notRun: [] })
  }

  return rows
}
