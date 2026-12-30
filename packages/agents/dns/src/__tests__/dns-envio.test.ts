import { describe, it, expect } from 'vitest'
import { DnsAgent, hasOwnEmailDns } from '../index.js'

const dmarcFix = async (spf: string | null) => {
  const fail = () => Promise.reject(Object.assign(new Error('x'), { code: 'ENOTFOUND' }))
  const f = await new DnsAgent({ resolveMx: fail, resolveTxt: (n) => (n === 'x.com' && spf ? Promise.resolve([[spf]]) : fail()) }).run({
    target: { name: 'd', url: 'https://x.com', stack: [] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
  const d = f.find((x) => x.title.startsWith('Sem registro DMARC'))!
  return `${d.recommendation} ${d.proposedFix?.description}`
}

describe('sem MX não quer dizer que não envia', () => {
  it.each(['v=spf1 include:_spf.resend.com -all', 'v=spf1 ip4:1.2.3.4 -all', 'v=spf1 a -all', 'v=spf1 redirect=_spf.y.com', 'v=spf1 ~all', null])(
    'SPF %s → começa por p=none com relatório', async (spf) => {
      const fix = await dmarcFix(spf)
      expect(fix).toMatch(/v=DMARC1; p=none; rua=/)
      expect(fix).not.toMatch(/v=DMARC1; p=reject/)
    })
  it('só "v=spf1 -all" declara que não envia → p=reject', async () => {
    expect(await dmarcFix('v=spf1 -all')).toMatch(/v=DMARC1; p=reject/)
  })
})

it.each([['meu.vercel.app', false], ['x.github.io', false], ['x.netlify.app', false], ['x.pages.dev', false], ['x.y.workers.dev', false],
  ['127.0.0.1', false], ['[::1]', false], ['localhost', false], ['fracta.pro', true]])('hasOwnEmailDns(%s) = %s', (h, v) => expect(hasOwnEmailDns(h)).toBe(v))
