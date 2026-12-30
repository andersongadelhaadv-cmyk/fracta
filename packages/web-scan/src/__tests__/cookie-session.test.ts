import { describe, it, expect } from 'vitest'
import { findCookieIssues } from '../cookie-check.js'
import { diffScans } from '../diff.js'
import type { PassiveScanResult } from '../types.js'

const issues = (...c: string[]) => findCookieIssues(c, 'x', 'r')
const scan = (...c: string[]) => ({
  url: 'https://a.test', findings: issues(...c), grade: 'A', score: 90, verdict: 'ok', checks: [], scannedAt: '', engine: 'e',
}) as PassiveScanResult

describe('cookies: sessão pesa mais, o resto é agrupado', () => {
  it.each(['session', 'sid', 'connect.sid', 'PHPSESSID', 'JSESSIONID', 'ASPSESSIONIDQABCDEFG', 'ASP.NET_SessionId', 'laravel_session', 'auth',
    'access_token', 'jwt', 'sess_1', '__Host-sid'])('%s sem HttpOnly → medium', (n) => {
    expect(issues(`${n}=1; Secure; SameSite=Lax`)).toMatchObject([{ severity: 'medium' }])
  })
  it.each(['theme', 'author', 'inside', 'sidebar', 'assess', '_hjSession_1'])('%s → low', (n) => {
    expect(issues(`${n}=1`)).toMatchObject([{ severity: 'low' }])
  })
  it('sessão só sem SameSite → low', () => {
    expect(issues('sid=1; Secure; HttpOnly')).toMatchObject([{ severity: 'low' }])
  })
  it('dez cookies comuns são um achado só, com os nomes', () => {
    const f = issues(...Array.from({ length: 10 }, (_, i) => `pref${i}=1; Secure`))
    expect(f).toHaveLength(1)
    for (let i = 0; i < 10; i++) expect(f[0].evidence).toContain(`pref${i} [HttpOnly, SameSite]`)
  })
  it('token anti-CSRF não precisa de HttpOnly', () => {
    expect(issues('XSRF-TOKEN=a; Secure; SameSite=Lax', 'csrftoken=a; Secure; SameSite=Lax')).toEqual([])
    expect(issues('XSRF-TOKEN=a')[0]).toMatchObject({ severity: 'low', evidence: expect.stringMatching(/\[Secure, SameSite\]$/) })
  })
  it('900 cookies de sessão também cabem num relatório pequeno', () => {
    expect(JSON.stringify(issues(...Array.from({ length: 900 }, (_, i) => `sess${i}=1`))).length).toBeLessThan(5_000)
  })
})

describe('cookies no monitor', () => {
  it('sufixo aleatório não é cookie novo', () => {
    const [a, b] = [scan('ASPSESSIONIDQABCDEFG=x'), scan('ASPSESSIONIDCSTTRRSA=y')]
    expect(a.findings[0].id).toBe(b.findings[0].id)
    expect(diffScans(a, b)).toMatchObject({ regressed: false, newFindings: [] })
  })
  it('sufixo aleatório curto também não', () => {
    expect(diffScans(scan('s_3f1a22bc=x'), scan('s_90ab12cd=y')).regressed).toBe(false)
  })
  it('perder uma flag num cookie já listado é achado novo', () => {
    const d = diffScans(scan('session=x; HttpOnly; SameSite=Lax'), scan('session=x; SameSite=Lax'))
    expect(d.regressed).toBe(true)
    expect(d.newFindings).toHaveLength(1)
  })
  it('só o grupo que piorou aparece como novo', () => {
    expect(diffScans(scan('sid=1', 'a=1'), scan('sid=1', 'a=1', 'b=1')).newFindings.map((f) => f.severity)).toEqual(['low'])
  })
  it('corrigir parte das flags da sessão (medium → low) não é piora', () => {
    expect(diffScans(scan('sid=1'), scan('sid=1; Secure; HttpOnly'))).toMatchObject({ regressed: false, newFindings: [] })
  })
})
