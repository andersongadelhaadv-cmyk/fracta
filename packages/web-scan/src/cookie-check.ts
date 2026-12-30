import type { Finding } from '@fracta/core'
import { stableFindingId } from '@fracta/core'
import { TRACKING_COOKIE } from './lgpd-lite.js'

const FLAGS = ['Secure', 'HttpOnly', 'SameSite']
const SESSION = /session|sessid|(?:^|[^a-z])(?:sess|sid(?![a-z]))|auth(?!or(?!iz))|token|jwt/i
/** Token anti-CSRF: o JavaScript da página precisa ler, então HttpOnly o quebraria. */
const CSRF = /xsrf|csrf/i
const MAX_LISTED = 20
const NO_NAME = '(sem nome)'

/**
 * Nome do cookie para EXIBIR. O alvo escolhe esse texto, que chega a relatórios e a LLMs
 * (via MCP): fora do alfabeto do RFC 6265 vira `?`, e nome longo é cortado. Sufixo sorteado
 * vira `*`: senão cada visita teria um cookie "novo" e o monitor alertaria toda semana.
 */
function cookieName(raw: string): string {
  const name = raw.split(/[=;]/)[0].trim()
    .replace(/^(ASPSESSIONID)[A-Z]{8}$/i, '$1*')
    .replace(/^(\.AspNetCore\.(?:Correlation|OpenIdConnect\.Nonce)\.).+$/i, '$1*')
    .replace(/([_.-])(?=[0-9a-f]*\d)[0-9a-f]{8,}$/i, '$1*')
    .replace(/[^\w!#$%&'*+.^`|~-]/g, '?').slice(0, 64)
  return name || NO_NAME
}

type WeakCookie = [name: string, missing: string[]]

/**
 * Cookies sem flags (passivo), em no máximo dois achados: sessão exposta (medium) e o resto
 * (low). Agrupar mantém o relatório pequeno e desconta uma vez a mesma falha de configuração.
 */
export function findCookieIssues(setCookies: string[], saas: string, runId: string): Finding[] {
  const weak = new Map<string, string[]>()
  for (const raw of setCookies) {
    const name = cookieName(raw)
    // Atributos vêm após o 1º ';'. Parse por atributo evita falso-negativo quando
    // o VALOR do cookie contém a palavra "secure" (ex.: session=secure-token).
    const attrs = raw.split(';').slice(1).map((s) => s.trim().toLowerCase().split('=')[0].trim())
    const missing = FLAGS.filter((flag) =>
      (!attrs.includes(flag.toLowerCase()) && !(flag === 'HttpOnly' && CSRF.test(name))) || weak.get(name)?.includes(flag))
    if (missing.length > 0) weak.set(name, missing)
  }
  // Ordem fixa: se o servidor embaralhar os cookies, a lista cortada é a mesma no próximo scan.
  const all = [...weak].sort(([a], [b]) => (a < b ? -1 : 1))
  const isExposedSession = ([name, missing]: WeakCookie) =>
    SESSION.test(name) && !CSRF.test(name) && !TRACKING_COOKIE.test(name) && missing.some((m) => m !== 'SameSite')
  return [
    ...group(all.filter(isExposedSession), true, saas, runId),
    ...group(all.filter((c) => !isExposedSession(c)), false, saas, runId),
  ]
}

function group(cookies: WeakCookie[], session: boolean, saas: string, runId: string): Finding[] {
  if (cookies.length === 0) return []
  const names = cookies.map(([name]) => name)
  const more = (shown: number) => (names.length > shown ? ` e mais ${names.length - shown}` : '')
  const example = names.length === 1 ? names[0] : '<cookie>'
  const listed = cookies.slice(0, MAX_LISTED).map(([name, missing]) => `${name} [${missing.join(', ')}]`).join(', ')
  return [{
    id: stableFindingId({ saas, camada: 'security', rule: session ? 'cookie-flags-session' : 'cookie-flags', location: 'set-cookie' }),
    runId,
    agent: 'COOKIE Check',
    category: 'security',
    camada: 'security',
    severity: session ? 'medium' : 'low',
    title: `${session ? 'Cookie de sessão' : 'Cookie'} sem flags de segurança: ${names.slice(0, 3).join(', ')}${more(3)}`,
    description: session
      ? `${names.length} cookie(s) com nome de sessão ou autenticação sem Secure ou HttpOnly. Sem HttpOnly, um script injetado (XSS) lê o cookie; sem Secure, ele pode trafegar por HTTP. Quem o obtém entra na conta da vítima.`
      : `${names.length} cookie(s) sem todas as flags. Sem elas o cookie fica mais exposto a leitura por script (XSS), a HTTP e a envio cross-site (CSRF).`,
    evidence: `Faltam flags em: ${listed}${more(MAX_LISTED)}`,
    recommendation: session
      ? `Defina as flags que faltam, por exemplo:\n\`Set-Cookie: ${example}=<valor>; Path=/; Secure; HttpOnly; SameSite=Lax\``
      : 'Defina Secure e SameSite=Lax em todos os cookies, e HttpOnly nos que o JavaScript da página não precisa ler. Token anti-CSRF fica sem HttpOnly.',
    ...(session ? {
      proposedFix: {
        description:
          `Express:  res.cookie('${example}', v, { secure: true, httpOnly: true, sameSite: 'lax' }) .  ` +
          `Next.js (route handler):  cookies().set('${example}', v, { secure: true, httpOnly: true, sameSite: 'lax', path: '/' }) .`,
        riskOfApplying:
          'PROPOSTA — não aplicada. HttpOnly impede leitura via JS (correto p/ cookie de sessão; quebra só se algum front lê esse cookie por JS). SameSite=Strict pode quebrar login via redirect cross-site — use Lax nesses casos.',
      },
    } : {}),
    references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
    createdAt: new Date(),
  }]
}

/** Relê os achados de um relatório salvo: cookies listados com o que falta em cada um, e o total. */
function readCookies(findings: Finding[]): { listed: Map<string, string[]>; total: number } {
  const listed = new Map<string, string[]>()
  let more = 0
  for (const f of findings) {
    if (f.agent !== 'COOKIE Check') continue
    for (const [, name, missing] of (f.evidence ?? '').matchAll(/(\(sem nome\)|[^\s[\],]+) \[([^\]]*)\]/g)) listed.set(name, missing.split(', '))
    more += Number(/ e mais (\d+)$/.exec(f.evidence ?? '')?.[1] ?? 0)
  }
  return { listed, total: listed.size + more }
}

/**
 * Achados de cookie que pioraram. O id do grupo não muda, então compara-se o conteúdo: cookie
 * novo na lista ou flag perdida. Lista anterior cortada: um nome que não estava nela pode ser
 * antigo, e só o total prova que há cookie novo.
 */
export function worsenedCookies(previous: Finding[], current: Finding[]): Finding[] {
  const before = readCookies(previous)
  const cookies = current.filter((f) => f.agent === 'COOKIE Check')
  const cut = before.total > before.listed.size
  const worse = cookies.filter((f) => [...readCookies([f]).listed].some(([name, missing]) => {
    const old = before.listed.get(name)
    return old ? missing.some((flag) => !old.includes(flag)) : !cut
  }))
  return worse.length > 0 || readCookies(cookies).total <= before.total ? worse : cookies
}
