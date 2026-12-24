import { it, expect, afterEach, vi } from 'vitest'
import { SupabaseSkill } from '../index.js'

afterEach(() => vi.unstubAllGlobals())
it('evidência traz só nomes de chaves, nunca o corpo da resposta', async () => {
  const corpo = '{"linha":"Unique constraint failed cpf 111.222.333-44 de Fulano"}'
  vi.stubGlobal('fetch', async (u: string) => new URL(u).pathname === '/rest/v1/'
    ? new Response(corpo, { status: 200, headers: { 'content-type': 'application/json' } })
    : new Response('{}', { status: 404 }))
  const f = await new SupabaseSkill().run({
    target: { name: 'd', url: 'http://x.test', stack: ['supabase'] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
  expect(f).toHaveLength(1)
  expect(f[0].evidence).toContain('chaves: linha')
  expect(JSON.stringify(f)).not.toMatch(/Fulano|111\.222/)
})

it('SPA que devolve index.html para tudo não é REST root nem bucket aberto', async () => {
  vi.stubGlobal('fetch', async () => new Response('<!doctype html><div></div>', { status: 200, headers: { 'content-type': 'text/html' } }))
  expect(await new SupabaseSkill().run({
    target: { name: 'd', url: 'http://x.test', stack: ['supabase'] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })).toEqual([])
})
