import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { InfraAgent } from '../index.js'
import type { TargetInfra, ScanScope } from '@fracta/core'

let dir: string
beforeAll(async () => { dir = await mkdtemp(join(tmpdir(), 'fracta-infra2-')) })
afterAll(() => rm(dir, { recursive: true, force: true }))

const run = (infra: TargetInfra, open = false) => new InfraAgent(async () => open).run({
  target: { name: 'd', url: 'https://d.test', stack: [], infra },
  depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
} satisfies ScanScope)
const compose = async (...body: string[]) => {
  const p = join(dir, 'docker-compose.yml')
  await writeFile(p, ['services:', '  db:', '    user: "999"', ...body].join('\n'))
  return run({ dockerComposePath: p })
}

describe('InfraAgent — arquivo configurado que não existe', () => {
  it('só arquivos inexistentes → skip degradado, nunca ok', async () => {
    await expect(run({ dockerComposePath: join(dir, 'nao.yml'), sshConfigPath: join(dir, 'nao') }))
      .rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  })
  it('com outro achado relevante → mantém o achado e avisa o que não foi lido', async () => {
    const f = await run({ host: '203.0.113.1', dockerComposePath: join(dir, 'nao.yml') }, true)
    expect(f.some(x => x.severity === 'critical')).toBe(true)
    expect(f.find(x => x.severity === 'info')?.description).toContain('nao.yml')
  })
})

describe('InfraAgent — portas publicadas', () => {
  it.each(['- "5433:5432"', '- 5433:5432/tcp', '- "0.0.0.0:15432:5432"', '- "${DB_PORT:-5433}:5432"', '- "5432:5432"'])(
    'acusa %s', async (l) => {
      expect((await compose('    ports:', `      ${l}`)).some(f => f.title.includes('publica porta'))).toBe(true)
    })
  it.each(['- DATABASE_HOST=10.0.0.5:5432', '- "5432"', '- "8080:80"', 'URL: postgres://10.0.0.5:5432/app'])(
    'não acusa %s', async (l) => {
      expect((await compose('    environment:', `      ${l}`)).some(f => f.title.includes('publica porta'))).toBe(false)
    })
})

describe('InfraAgent — segredo em texto plano', () => {
  it.each([
    'POSTGRES_PASSWORD_FILE: /run/secrets/pg', 'DB_PASSWORD: ${DB_PASSWORD:?obrigatorio}',
    'DB_PASSWORD: ${DB_PASSWORD:?defina a senha}', 'DB_PASSWORD: "${DB_PASSWORD?falta}"', 'DB_PASSWORD: ${DB_PASSWORD:-}',
  ])('não acusa %s', async (l) => {
    expect((await compose('    environment:', `      ${l}`)).filter(f => /texto plano/.test(f.title))).toEqual([])
  })
  it.each(['DB_PASSWORD: ficticia123', 'DB_PASSWORD: ${DB_PASSWORD:-ficticia123}'])('acusa %s', async (l) => {
    const f = await compose('    environment:', `      ${l}`)
    expect(f.some(x => /texto plano/.test(x.title))).toBe(true)
    expect(JSON.stringify(f)).not.toContain('ficticia123')
  })
})
