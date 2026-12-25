import { it, expect, afterEach, vi } from 'vitest'
import { PrismaSkill } from '../index.js'

afterEach(() => vi.unstubAllGlobals())
it('evidência traz só nomes de chaves, nunca o corpo da resposta', async () => {
  const corpo = '{"erro":"Unique constraint failed cpf 111.222.333-44 de Fulano"}'
  vi.stubGlobal('fetch', async (u: string) => new URL(u).pathname === '/api/users'
    ? new Response(corpo, { status: 200, headers: { 'content-type': 'application/json' } })
    : new Response('{}', { status: 404 }))
  const f = await new PrismaSkill().run({
    target: { name: 'd', url: 'http://x.test', stack: ['prisma'] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
  expect(f).toHaveLength(1)
  expect(f[0].evidence).toContain('chaves: erro')
  expect(JSON.stringify(f)).not.toMatch(/Fulano|111\.222/)
})
