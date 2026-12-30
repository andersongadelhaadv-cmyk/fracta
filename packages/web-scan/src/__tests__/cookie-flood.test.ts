import { expect, it } from 'vitest'
import { findCookieIssues } from '../cookie-check.js'
import { diffScans } from '../diff.js'
import type { PassiveScanResult } from '../types.js'

it('site com centenas de cookies não incha o relatório, e o resto é contado', () => {
  const cookies = Array.from({ length: 900 }, (_, i) => `c${i}=1`)
  const f = findCookieIssues(cookies, 'x', 'r')
  expect(f).toHaveLength(21)
  expect(f[20]).toMatchObject({ severity: 'info', title: 'Mais 880 cookie(s) sem flags de segurança' })
  expect(JSON.stringify(f).length).toBeLessThan(50_000)
  // Ordem embaralhada → mesmos achados, senão o monitor veria piora onde não houve.
  expect(findCookieIssues([...cookies].reverse(), 'x', 'r').map((x) => x.id)).toEqual(f.map((x) => x.id))
})

it('nome gigante é cortado', () => {
  const [f] = findCookieIssues([`${'n'.repeat(15_000)}=1`], 'x', 'r')
  expect(JSON.stringify(f).length).toBeLessThan(3_000)
})

it('acima do teto, corrigir um cookie não vira "seu site piorou"; ganhar outro vira', () => {
  const names = Array.from({ length: 30 }, (_, i) => `c${i}=1`)
  const scan = (cookies: string[]) => ({
    url: 'https://a.test', findings: findCookieIssues(cookies, 'x', 'r'), grade: 'F', score: 0, verdict: 'ok',
    checks: [], scannedAt: '', engine: 'e',
  }) as unknown as PassiveScanResult
  const before = scan(names)
  for (let i = 0; i < 30; i++) {
    const d = diffScans(before, scan(names.filter((_, j) => j !== i)))
    expect([d.regressed, d.newFindings.length]).toEqual([false, 0])
  }
  expect(diffScans(before, scan(names.slice(0, 5))).regressed).toBe(false)
  const more = Array.from({ length: 40 }, (_, i) => `novo${i}=1`)
  expect(diffScans(before, scan([...names, ...more])).regressed).toBe(true)
})
