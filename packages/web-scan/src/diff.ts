import type { Finding } from '@fracta/core'
import type { PassiveScanResult, ScanGrade } from './types.js'
import { isCspAbsent, isCspFinding } from '@fracta/agent-headers'
import { worsenedCookies } from './cookie-check.js'
import { isHttpsProblem } from './https-check.js'

/**
 * Diff entre dois scans do MESMO alvo — a base do resumo semanal por e-mail (#4).
 * Puro e determinístico. Honra o invariante de honestidade: nota nula (inconclusivo)
 * NUNCA vira regressão inventada — o delta fica `unknown`.
 */
export interface ScanDiff {
  url: string
  previousGrade: ScanGrade | null
  currentGrade: ScanGrade | null
  /** 'improved' | 'worsened' | 'same' | 'unknown' (alguma nota nula, ou os scans não rodaram os mesmos checks). */
  gradeDelta: 'improved' | 'worsened' | 'same' | 'unknown'
  newFindings: Finding[]
  resolvedFindings: Finding[]
  /** nota mudou OU o conjunto de achados mudou. */
  changed: boolean
  /** piorou de verdade: nota caiu, surgiram achados novos OU o certificado ficou inválido. */
  regressed: boolean
}

// A=melhor ... F=pior. Ausente = não avaliado (inconclusivo).
const GRADE_RANK: Record<ScanGrade, number> = { A: 0, B: 1, C: 2, D: 3, E: 4, F: 5 }

/** Assinatura estável de um achado: usa `id` quando há, senão `severity::title`. */
function findingKey(f: Finding): string {
  return f.id && f.id.length > 0 ? f.id : `${f.severity}::${f.title}`
}

const CHECK_OF_AGENT: Record<string, string> = {
  'HEADERS Agent': 'security-headers',
  'HTTP Status': 'security-headers',
  'HTTPS Check': 'https',
  'COOKIE Check': 'cookies+lgpd',
  'LGPD-lite (beta)': 'cookies+lgpd',
  'DNS Agent': 'email-dns',
}
/** Proteções que podem faltar por inteiro ou estar fracas: `absent` é o pior estado de cada uma. */
const PROTECTIONS: Array<{ about: RegExp; absent: RegExp }> = [
  { about: /\bSPF\b/, absent: /^Sem registro SPF/ },
  { about: /\bDMARC\b/, absent: /^Sem registro DMARC/ },
  { about: /\bHSTS\b|: strict-transport-security$/, absent: /: strict-transport-security$/ },
  { about: /frame-ancestors|: x-frame-options$/, absent: /: x-frame-options$/ },
]
const WEIGHT: Finding['severity'][] = ['info', 'low', 'medium', 'high', 'critical']

/** Quem não tinha a proteção e publicou uma versão fraca dela melhorou: o achado novo só troca de nome. */
function isPartialFix(f: Finding, previous: Finding[], currKeys: Set<string>): boolean {
  return PROTECTIONS.some(({ about, absent }) => about.test(f.title) && previous.some((p) =>
    p.agent === f.agent && absent.test(p.title) && !currKeys.has(findingKey(p)) &&
    WEIGHT.indexOf(f.severity) <= WEIGHT.indexOf(p.severity)))
}

const checkOf = (f: Finding): string | undefined =>
  isHttpsProblem(f, 'no-redirect') ? 'http-redirect' : CHECK_OF_AGENT[f.agent]

/** Todo check que rodou em `current` também rodou em `reference`? Senão, o que ele acha parece novo sem ser. */
export function coversChecks(reference: PassiveScanResult, current: PassiveScanResult): boolean {
  const ran = new Set(reference.checks.filter((c) => c.status === 'ok').map((c) => c.name))
  return current.checks.every((c) => c.status !== 'ok' || ran.has(c.name))
}

export function diffScans(previous: PassiveScanResult, current: PassiveScanResult): ScanDiff {
  const prevKeys = new Set(previous.findings.map(findingKey))
  const currKeys = new Set(current.findings.map(findingKey))

  // Só se compara o que os dois scans mediram: achado de um check que não rodou do outro lado
  // pareceria novo (ou resolvido) sem ser.
  const ran = (r: PassiveScanResult) => new Set(r.checks.filter((c) => c.status === 'ok').map((c) => c.name))
  const [prevRan, currRan] = [ran(previous), ran(current)]
  const covered = coversChecks(previous, current)
  const sameChecks = covered && coversChecks(current, previous)
  const comparable = (f: Finding): boolean => {
    const check = checkOf(f)
    // Sem check declarado (scan antigo ou agente desconhecido): vale se nada rodou só agora.
    return sameChecks || (check === undefined ? covered : prevRan.has(check) && currRan.has(check))
  }

  // Quem não tinha CSP e publicou um incompleto melhorou, apesar dos achados novos sobre ele.
  const hadCsp = !previous.findings.some(isCspAbsent)
  const worseCookies = new Set(worsenedCookies(previous.findings, current.findings))
  const isNew = (f: Finding): boolean => {
    if (f.agent === 'COOKIE Check') return worseCookies.has(f)
    return !prevKeys.has(findingKey(f)) && (hadCsp || !isCspFinding(f)) && !isPartialFix(f, previous.findings, currKeys)
  }
  const badCertificate = (f: Finding) => isHttpsProblem(f, 'bad-certificate')
  const newFindings = current.findings.filter((f) => isNew(f) && (comparable(f) || badCertificate(f)))
  const resolvedFindings = previous.findings.filter((f) => !currKeys.has(findingKey(f)) && comparable(f))

  let gradeDelta: ScanDiff['gradeDelta']
  if (previous.grade === null || current.grade === null || !sameChecks) {
    gradeDelta = 'unknown'
  } else {
    const d = GRADE_RANK[current.grade] - GRADE_RANK[previous.grade]
    gradeDelta = d === 0 ? 'same' : d > 0 ? 'worsened' : 'improved'
  }

  const findingsChanged = newFindings.length > 0 || resolvedFindings.length > 0
  const changed = gradeDelta === 'worsened' || gradeDelta === 'improved' || findingsChanged
  // Regressão só quando piora medível: nota caiu OU achado novo acima de `info`. Contra um scan
  // inconclusivo ou de outra versão das regras, nada é piora. Exceção: certificado inválido é um
  // fato medido, mesmo sem nota.
  const graded = previous.grade !== null && current.grade !== null && previous.engine === current.engine
  const regressed = newFindings.some(badCertificate) ||
    (graded && (gradeDelta === 'worsened' || newFindings.some((f) => f.severity !== 'info')))

  return {
    url: current.url,
    previousGrade: previous.grade,
    currentGrade: current.grade,
    gradeDelta,
    newFindings,
    resolvedFindings,
    changed,
    regressed,
  }
}
