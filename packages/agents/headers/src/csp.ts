import type { Severity } from '@fracta/core'

export interface CspIssue {
  rule: string
  severity: Severity
  title: string
  detail: string
  recommendation: string
}

type Policy = Map<string, string[]>

/**
 * Vírgula separa políticas independentes (é assim que o fetch junta headers repetidos).
 * Dentro de uma política, a PRIMEIRA ocorrência de cada diretiva vence.
 */
function parsePolicies(header: string): Policy[] {
  return header.split(',').map(p => p.trim()).filter(Boolean).map((policy) => {
    const map: Policy = new Map()
    for (const part of policy.split(';')) {
      const [name, ...vals] = part.trim().split(/\s+/)
      const key = name?.toLowerCase()
      if (key && !map.has(key)) map.set(key, vals.map(v => v.toLowerCase()))
    }
    return map
  })
}

/** Lista efetiva: a primeira diretiva declarada na cadeia de fallback; `undefined` = sem restrição. */
const effective = (p: Policy, ...chain: string[]): string[] | undefined =>
  chain.map(d => p.get(d)).find(v => v !== undefined)

const scriptElem = (p: Policy) => effective(p, 'script-src-elem', 'script-src', 'default-src')
const scriptAttr = (p: Policy) => effective(p, 'script-src-attr', 'script-src', 'default-src')
const scriptEval = (p: Policy) => effective(p, 'script-src', 'default-src')
const style = (p: Policy) => effective(p, 'style-src', 'default-src')

const hasNonceOrHash = (list: string[]): boolean => list.some(v => /^'(?:nonce|sha256|sha384|sha512)-/.test(v))

/** Fonte que vale para qualquer host: `*`, `http:`/`https:` ou curinga com esquema (`https://*`). */
const isAnyHost = (v: string): boolean => /^https?:$|^(?:https?:\/\/)?\*(?::(?:\d+|\*))?(?:\/.*)?$/.test(v)

/** O navegador ignora 'unsafe-inline' quando há nonce/hash. */
const inlineAllowed = (list: string[]): boolean => list.includes("'unsafe-inline'") && !hasNonceOrHash(list)

const broadScript = (list: string[]): boolean => {
  // Com strict-dynamic + nonce/hash o navegador ignora hosts e esquemas da lista.
  if (list.includes("'strict-dynamic'") && hasNonceOrHash(list)) return false
  return list.some(v => isAnyHost(v) || v === 'data:')
}

/** Alguma política (em imposição) impede que um site qualquer embuta a página em iframe? */
export function restrictsFraming(header: string): boolean {
  return parsePolicies(header).some((p) => {
    const list = p.get('frame-ancestors')
    return list !== undefined && !list.some(isAnyHost)
  })
}

/**
 * Análise DETERMINÍSTICA de um Content-Security-Policy (parseia a policy, não só a
 * presença). Confiança alta — é o texto real do header. Prioriza o que ANULA a
 * proteção (unsafe-inline em script = high) sobre o que é só endurecimento (low).
 *
 * Havendo mais de uma política, o navegador exige que TODAS permitam: um defeito só
 * existe quando nenhuma delas o bloqueia.
 */
export function analyzeCsp(header: string): CspIssue[] {
  const policies = parsePolicies(header)
  const issues: CspIssue[] = []

  /** `test` vale em alguma lista declarada, e nenhuma outra política o bloqueia. */
  const holds = (lists: (p: Policy) => Array<string[] | undefined>, test: (list: string[]) => boolean): boolean =>
    policies.some(p => lists(p).some(l => l !== undefined && test(l))) &&
    policies.every(p => lists(p).some(l => l === undefined || test(l)))
  const nobodyHas = (dir: string): boolean => policies.every(p => !p.has(dir))
  /** Diretiva sem fallback em default-src: ausente ou liberada para qualquer host em todas as políticas. */
  const open = (dir: string): boolean => policies.every(p => p.get(dir)?.some(isAnyHost) ?? true)

  // 'unsafe-inline' em script-src ANULA a principal proteção do CSP → high.
  if (holds(p => [scriptElem(p), scriptAttr(p)], inlineAllowed)) {
    issues.push({
      rule: 'csp-unsafe-inline-script', severity: 'high',
      title: "CSP com 'unsafe-inline' em script-src",
      detail: "'unsafe-inline' autoriza QUALQUER script inline — inclusive o injetado por XSS. Isso anula a principal proteção do CSP: o header existe, mas contra XSS não vale quase nada.",
      recommendation: "Remova 'unsafe-inline' de script-src e use nonce por request ou hash dos scripts inline (com 'strict-dynamic').",
    })
  }
  // 'unsafe-eval' → amplia superfície de XSS.
  if (holds(p => [scriptEval(p)], l => l.includes("'unsafe-eval'"))) {
    issues.push({
      rule: 'csp-unsafe-eval', severity: 'medium',
      title: "CSP com 'unsafe-eval' em script-src",
      detail: "'unsafe-eval' reabre eval()/new Function()/setTimeout(string) — amplia a superfície de XSS.",
      recommendation: "Remova 'unsafe-eval' e refatore o código que depende de eval/Function dinâmicos.",
    })
  }
  // Sem script-src nem default-src → scripts irrestritos.
  if (nobodyHas('script-src') && nobodyHas('default-src')) {
    issues.push({
      rule: 'csp-no-script-src', severity: 'medium',
      title: 'CSP sem script-src nem default-src',
      detail: 'Sem script-src (nem default-src como fallback), a origem dos scripts não é restringida pela policy.',
      recommendation: "Defina script-src 'self' (+ nonce/hash p/ inline) ou ao menos um default-src 'self'.",
    })
  }
  // script-src amplo (*, https:, data:) → quase qualquer origem.
  if (holds(p => [scriptElem(p)], broadScript)) {
    issues.push({
      rule: 'csp-broad-script-src', severity: 'medium',
      title: 'CSP com script-src muito amplo (*, https: ou data:)',
      detail: "Permitir '*', 'https:', 'http:', 'https://*' ou 'data:' em script-src deixa carregar script de quase qualquer origem (com data:, o próprio atacante escreve o script na URL) — enfraquece muito a proteção.",
      recommendation: 'Liste apenas as origens confiáveis; prefira nonce/hash + strict-dynamic a curingas.',
    })
  }
  // Sem default-src → diretivas não declaradas ficam sem fallback.
  if (nobodyHas('default-src')) {
    issues.push({
      rule: 'csp-no-default-src', severity: 'low',
      title: 'CSP sem default-src',
      detail: 'Sem default-src, diretivas não declaradas (img-src, connect-src, font-src…) não têm fallback restritivo.',
      recommendation: "Adicione default-src 'self' como base e sobreponha só o necessário.",
    })
  }
  // object-src não travado → vetor legado (<object>/<embed>). Herda de default-src.
  if (policies.every(p => !effective(p, 'object-src', 'default-src')?.every(v => v === "'none'"))) {
    issues.push({
      rule: 'csp-object-src', severity: 'low',
      title: "CSP sem object-src 'none'",
      detail: "object-src 'none' bloqueia <object>/<embed>/<applet> — vetores legados de execução de conteúdo.",
      recommendation: "Adicione object-src 'none'.",
    })
  }
  // frame-ancestors ausente → clickjacking. NÃO tem fallback em default-src (só reporting/embedding),
  // então a ausência precisa disparar por si — é o que substitui X-Frame-Options.
  if (open('frame-ancestors')) {
    issues.push({
      rule: 'csp-no-frame-ancestors', severity: 'low',
      title: nobodyHas('frame-ancestors') ? 'CSP sem frame-ancestors' : 'CSP com frame-ancestors aberto a qualquer site',
      detail: "Sem um frame-ancestors restritivo, a página pode ser embutida em <iframe> por qualquer origem — vetor de clickjacking (UI redress). frame-ancestors não herda de default-src.",
      recommendation: "Adicione frame-ancestors 'none' (ou 'self'/origens confiáveis). É o substituto moderno do X-Frame-Options.",
    })
  }
  // form-action ausente → um form injetado pode postar credenciais p/ origem arbitrária.
  if (open('form-action')) {
    issues.push({
      rule: 'csp-no-form-action', severity: 'low',
      title: nobodyHas('form-action') ? 'CSP sem form-action' : 'CSP com form-action aberto a qualquer site',
      detail: "Sem um form-action restritivo, um <form> injetado (via XSS/HTML injection) pode enviar dados/credenciais para uma origem externa. Também não herda de default-src.",
      recommendation: "Adicione form-action 'self' (+ origens de checkout/SSO que precisem receber POST).",
    })
  }
  // base-uri ausente → <base> injetado sequestra URLs relativas.
  if (open('base-uri')) {
    issues.push({
      rule: 'csp-no-base-uri', severity: 'low',
      title: nobodyHas('base-uri') ? 'CSP sem base-uri' : 'CSP com base-uri aberto a qualquer site',
      detail: "Sem base-uri 'self', uma tag <base> injetada pode redirecionar todas as URLs relativas (roubo de recursos/scripts).",
      recommendation: "Adicione base-uri 'self'.",
    })
  }
  // 'unsafe-inline' em style-src → menor risco, mas ainda relevante.
  if (holds(p => [style(p)], inlineAllowed)) {
    issues.push({
      rule: 'csp-unsafe-inline-style', severity: 'info',
      title: "CSP com 'unsafe-inline' em style-src",
      detail: 'Menor risco que em scripts, mas permite CSS injetado (UI redress/exfiltração via seletores). Informativo.',
      recommendation: 'Prefira nonce/hash para estilos inline quando viável.',
    })
  }
  return issues
}
