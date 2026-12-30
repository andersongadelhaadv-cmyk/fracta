import { expect, it } from 'vitest'
import { findCookieIssues } from '../cookie-check.js'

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
