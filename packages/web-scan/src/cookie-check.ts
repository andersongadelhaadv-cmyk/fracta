import type { Finding } from '@fracta/core'
import { stableFindingId } from '@fracta/core'

/**
 * Nome do cookie para EXIBIR. O alvo escolhe esse texto, que chega a relatórios e a LLMs
 * (via MCP): fora do alfabeto do RFC 6265 vira `?`, e nome longo é cortado.
 */
function cookieName(raw: string): string {
  const name = raw.split(/[=;]/)[0].trim().replace(/[^\w!#$%&'*+.^`|~-]/g, '?').slice(0, 64)
  return name || '(sem nome)'
}

/** Cada achado ocupa ~1 KB no relatório salvo: sem teto, um site com 900 cookies grava mais de 1 MB. */
const MAX_COOKIE_FINDINGS = 20

/** Total de cookies sem flags quando o relatório só detalha parte deles; null se detalha todos. */
export function truncatedCookieTotal(findings: Finding[]): number | null {
  const more = findings.find((f) => f.agent === 'COOKIE Check' && f.severity === 'info')
  const total = /^cookies sem flags: (\d+)$/.exec(more?.evidence ?? '')
  return total ? Number(total[1]) : null
}

/** Analisa headers Set-Cookie (passivo). Cookie sem Secure/HttpOnly/SameSite → finding low. */
export function findCookieIssues(setCookies: string[], saas: string, runId: string): Finding[] {
  const out: Finding[] = []
  for (const raw of setCookies) {
    const name = cookieName(raw)
    // Atributos vêm após o 1º ';'. Parse por atributo evita falso-negativo quando
    // o VALOR do cookie contém a palavra "secure" (ex.: session=secure-token).
    const attrs = raw.split(';').slice(1).map((s) => s.trim().toLowerCase())
    const has = (attr: string) => attrs.some((a) => a === attr || a.startsWith(`${attr}=`))
    const missing: string[] = []
    if (!has('secure')) missing.push('Secure')
    if (!has('httponly')) missing.push('HttpOnly')
    if (!has('samesite')) missing.push('SameSite')
    if (missing.length === 0) continue
    out.push({
      id: stableFindingId({ saas, camada: 'security', rule: `cookie-flags:${name}`, location: name }),
      runId,
      agent: 'COOKIE Check',
      category: 'security',
      camada: 'security',
      severity: 'low',
      title: `Cookie sem flags de segurança: ${name}`,
      description: `O cookie "${name}" não define: ${missing.join(', ')}. Sem essas flags ele é mais exposto a roubo (XSS) e envio cross-site (CSRF).`,
      evidence: `Set-Cookie: ${name}=… (faltam: ${missing.join(', ')})`,
      recommendation: 'Defina Secure, HttpOnly e SameSite (Lax/Strict) nos cookies de sessão.',
      proposedFix: {
        description:
          `Recrie o cookie "${name}" com as flags que faltam. No header:  Set-Cookie: ${name}=<valor>; Secure; HttpOnly; SameSite=Lax; Path=/ .  ` +
          `Express:  res.cookie('${name}', v, { secure: true, httpOnly: true, sameSite: 'lax' }) .  ` +
          `Next.js (route handler):  cookies().set('${name}', v, { secure: true, httpOnly: true, sameSite: 'lax', path: '/' }) .`,
        riskOfApplying:
          'PROPOSTA — não aplicada. HttpOnly impede leitura via JS (correto p/ cookie de sessão; quebra só se algum front lê esse cookie por JS). SameSite=Strict pode quebrar login via redirect cross-site — use Lax nesses casos.',
      },
      references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
      createdAt: new Date(),
    })
  }
  if (out.length <= MAX_COOKIE_FINDINGS) return out
  // Ordem fixa: se o servidor embaralhar os cookies, os mesmos 20 aparecem no próximo scan.
  const kept = out.sort((a, b) => (a.id < b.id ? -1 : 1)).slice(0, MAX_COOKIE_FINDINGS)
  const rest = out.length - kept.length
  return [...kept, {
    id: stableFindingId({ saas, camada: 'security', rule: 'cookie-flags-more', location: 'set-cookie' }),
    runId,
    agent: 'COOKIE Check',
    category: 'security',
    camada: 'security',
    severity: 'info',
    title: `Mais ${rest} cookie(s) sem flags de segurança`,
    evidence: `cookies sem flags: ${out.length}`,
    description: `O site define ${out.length} cookies sem todas as flags. O relatório detalha ${kept.length}; os outros ${rest} têm o mesmo tipo de problema.`,
    recommendation: 'Aplique Secure, HttpOnly e SameSite a todos os cookies de sessão e remova os que não usa.',
    createdAt: new Date(),
  }]
}
