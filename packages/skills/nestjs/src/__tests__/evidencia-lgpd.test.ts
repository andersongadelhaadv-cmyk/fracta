import { it, expect, afterEach, vi } from 'vitest'
import { NestJSSkill } from '../index.js'

afterEach(() => vi.unstubAllGlobals())
it('evidência traz só nomes de chaves, nunca o corpo da resposta', async () => {
  const corpo = '{"DATABASE_URL":"Unique constraint failed cpf 111.222.333-44 de Fulano"}'
  vi.stubGlobal('fetch', async (u: string) => new URL(u).pathname === '/health'
    ? new Response(corpo, { status: 200, headers: { 'content-type': 'application/json' } })
    : new Response('{}', { status: 404 }))
  const f = await new NestJSSkill().run({
    target: { name: 'd', url: 'http://x.test', stack: ['nestjs'] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
  expect(f).toHaveLength(1)
  expect(f[0].evidence).toContain('chaves: DATABASE_URL')
  expect(JSON.stringify(f)).not.toMatch(/Fulano|111\.222/)
})
