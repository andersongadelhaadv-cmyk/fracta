import { describe, it, expect } from 'vitest'
import { DnsAgent, analyzeEmailDns, parseSpf, registrableDomain, type DnsResolver } from '../index.js'

type Txt = Record<string, string[] | string> // string = código de erro
const resolver = (txt: Txt, mx: string[] | string = 'ENOTFOUND'): DnsResolver => {
  const fail = (code: string) => Promise.reject(Object.assign(new Error(code), { code }))
  return {
    resolveTxt: (n) => {
      const v = txt[n] ?? 'ENOTFOUND'
      return typeof v === 'string' ? fail(v) : Promise.resolve(v.map(r => [r]))
    },
    resolveMx: () => typeof mx === 'string' ? fail(mx) : Promise.resolve(mx.map(exchange => ({ exchange, priority: 1 }))),
  }
}
const run = (r: DnsResolver, url = 'https://x.com') => new DnsAgent(r).run({
  target: { name: 'd', url, stack: [] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
})
const OK = 'v=spf1 -all'
const REJECT = 'v=DMARC1; p=reject'

describe('DNS — só ENOTFOUND/ENODATA provam ausência', () => {
  it.each(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED'])('%s → skip degradado, não "sem SPF"', async (code) => {
    await expect(run(resolver({ 'x.com': code }))).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
    await expect(run(resolver({ 'x.com': [OK], '_dmarc.x.com': code }))).rejects.toMatchObject({ degraded: true })
    await expect(run(resolver({}, code))).rejects.toMatchObject({ degraded: true })
  })
  it('ENODATA → ausência de verdade', async () => {
    const f = await run(resolver({ 'x.com': 'ENODATA', '_dmarc.x.com': 'ENODATA' }))
    expect(f.map(x => x.title)).toEqual(['Sem registro SPF em x.com', 'Sem registro DMARC em x.com'])
  })
  it('falha só nos seletores DKIM não derruba o resto nem vira "DKIM não detectado"', async () => {
    const txt: Txt = { 'x.com': [OK], '_dmarc.x.com': [REJECT] }
    for (const s of ['google', 'default', 'selector1', 'selector2', 'k1', 'resend', 's1', 'dkim']) txt[`${s}._domainkey.x.com`] = 'ETIMEOUT'
    expect(await run(resolver(txt, ['mx.x.com']))).toEqual([])
  })
})

describe('DNS — SPF', () => {
  it('tokeniza por espaço: domínio terminado em "-all" não é o mecanismo all', () => {
    expect(parseSpf([['v=spf1 include:spf-all.com']]).all).toBe('none')
    expect(parseSpf([['v=spf1 all']]).all).toBe('pass')
    expect(parseSpf([['v=spf1 mx ~ALL']]).all).toBe('softfail')
  })
  it('mais de um registro = inválido', async () => {
    const f = await run(resolver({ 'x.com': [OK, 'v=spf1 +all'], '_dmarc.x.com': [REJECT] }, ['mx']))
    expect(f.find(x => /SPF inválido/.test(x.title))?.severity).toBe('medium')
  })
  it('sem all: achado, salvo com redirect=', async () => {
    const d = { '_dmarc.x.com': [REJECT] }
    expect((await run(resolver({ 'x.com': ['v=spf1 mx'], ...d })))[0]).toMatchObject({ severity: 'low', title: 'SPF sem "all" em x.com' })
    expect(await run(resolver({ 'x.com': ['v=spf1 redirect=_spf.y.com'], ...d }))).toEqual([])
  })
})

describe('DNS — DMARC, DKIM e MX', () => {
  it('mais de um DMARC = inválido', async () => {
    const f = await run(resolver({ 'x.com': [OK], '_dmarc.x.com': [REJECT, 'v=DMARC1; p=none'] }))
    expect(f.map(x => x.title)).toEqual(['DMARC inválido em x.com: 2 registros'])
  })
  it('sp=none e pct<100 são low', async () => {
    const f = await run(resolver({ 'x.com': [OK], '_dmarc.x.com': ['v=DMARC1; p=reject; sp=none; pct=50'] }))
    expect(f.map(x => x.severity)).toEqual(['low', 'low'])
    expect(f[0].title).toContain('sp=none')
    expect(f[1].title).toContain('50%')
  })
  it('DKIM revogado (p= vazio) não conta como DKIM', async () => {
    const r = (p: string) => resolver({ 'google._domainkey.x.com': [`v=DKIM1; k=rsa; p=${p}`] })
    expect((await analyzeEmailDns('x.com', r(''))).dkim.found).toEqual([])
    expect((await analyzeEmailDns('x.com', r('MIGf'))).dkim.found).toEqual(['google'])
  })
  it.each(['', '.'])('MX nulo (%j) = não recebe e-mail', async (mx) => {
    expect((await analyzeEmailDns('x.com', resolver({}, [mx]))).hasMx).toBe(false)
  })
})

describe('DNS — domínio registrável', () => {
  it.each([
    ['www.clinica.med.br', 'clinica.med.br'], ['a.b.fabrica.ind.br', 'fabrica.ind.br'], ['x.dev.br', 'x.dev.br'],
    ['api.loja.app.br', 'loja.app.br'], ['shop.exemplo.sampa.br', 'exemplo.sampa.br'], ['a.meu.vercel.app', 'meu.vercel.app'],
    ['a.x.co.jp', 'x.co.jp'], ['a.b.c.com', 'c.com'],
  ])('%s → %s', (host, esperado) => expect(registrableDomain(host)).toBe(esperado))

  it('subdomínio de plataforma: não cobra DNS que o dono não controla', async () => {
    expect(await run(resolver({}), 'https://meu.vercel.app')).toEqual([])
  })
})
