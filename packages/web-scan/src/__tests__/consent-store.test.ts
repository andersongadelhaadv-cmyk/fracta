import { describe, it, expect } from 'vitest'
import { SqliteScanStore } from '../scan-store.js'
import { formatConfirmEmail } from '../confirm-email.js'

const H = 60 * 60 * 1000
const U = 'https://x.com/'

describe('assinatura só com confirmação do dono do e-mail', () => {
  it('pedido não ativa; confirmação ativa uma vez; link não se reusa', () => {
    const s = new SqliteScanStore(':memory:')
    const token = s.requestSubscription('a@x.com', U, 'v1')!
    expect(s.listActiveSubscriptions()).toHaveLength(0)
    expect(s.confirmSubscription(token)).toMatchObject({ email: 'a@x.com', url: U })
    expect(s.listActiveSubscriptions()).toHaveLength(1)
    expect(s.confirmSubscription(token)).toBeNull()
    expect(s.confirmSubscription('inventado')).toBeNull()
  })

  it('link vence em 48h', () => {
    const s = new SqliteScanStore(':memory:')
    const token = s.requestSubscription('a@x.com', U, 'v1', { now: () => 0 })!
    expect(s.confirmSubscription(token, { now: () => 49 * H })).toBeNull()
  })

  it('no máximo 3 e-mails por destinatário em 24h, somando todas as URLs', () => {
    const s = new SqliteScanStore(':memory:')
    const ask = (i: number, now: number) => s.requestSubscription('v@x.com', `https://${i}.com/`, 'v1', { now: () => now })
    expect([1, 2, 3, 4].map((i) => ask(i, i) !== null)).toEqual([true, true, true, false])
    expect(ask(5, 25 * H)).not.toBeNull()
  })

  it('quem já assina não recebe outro pedido', () => {
    const s = new SqliteScanStore(':memory:')
    s.confirmSubscription(s.requestSubscription('a@x.com', U, 'v1')!)
    expect(s.requestSubscription('a@x.com', U, 'v1')).toBeNull()
  })

  it('confirmar dois pedidos iguais mantém válido o primeiro link de cancelar', () => {
    const s = new SqliteScanStore(':memory:')
    const [t1, t2] = [s.requestSubscription('a@x.com', U, 'v1')!, s.requestSubscription('a@x.com', U, 'v1')!]
    const first = s.confirmSubscription(t1)!
    s.confirmSubscription(t2)
    expect(s.unsubscribe(first.unsubToken)).toBe(true)
  })

  it('cancelar apaga: o link de confirmação antigo não reativa', () => {
    const s = new SqliteScanStore(':memory:')
    const token = s.requestSubscription('a@x.com', U, 'v1')!
    const { unsubToken } = s.confirmSubscription(token)!
    expect(s.unsubscribe(unsubToken)).toBe(true)
    expect(s.listActiveSubscriptions()).toHaveLength(0)
    expect(s.confirmSubscription(token)).toBeNull()
  })

  it('e-mail escapa a URL do link', () => {
    expect(formatConfirmEmail({ url: U, confirmUrl: 'https://f/?a="><b>' }).html).not.toContain('"><b>')
  })
})

describe('retenção roda com o processo no ar', () => {
  it('scan vencido some no próximo save do dia seguinte, sem reinício', () => {
    const s = new SqliteScanStore(':memory:')
    const r = { url: U, findings: [], grade: 'A' as const, score: 100, verdict: 'ok' as const, checks: [], scannedAt: '' }
    const now = Date.now()
    const old = s.save(r, { now: () => now - 89 * 24 * H })
    expect(s.getByShareId(old)).not.toBeNull()
    s.save(r, { now: () => now + 2 * 24 * H })
    expect(s.getByShareId(old)).toBeNull()
  })
})
