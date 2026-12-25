import { it, expect, afterEach, vi } from 'vitest'
import { RaceAgent } from '../index.js'

afterEach(() => vi.unstubAllGlobals())
it('login configurado que falha e nada encontrado → skip degradado, não "ok"', async () => {
  vi.stubGlobal('fetch', async () => new Response('{}', { status: 401 }))
  await expect(new RaceAgent().run({
    target: { name: 'd', url: 'http://x.test', stack: [], auth: { type: 'jwt', endpoint: '/login', credentials: { email: 'a@x', password: 'p' } } },
    depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
})
