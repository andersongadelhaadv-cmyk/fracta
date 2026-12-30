import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { InfraAgent } from '../index.js'

let dir: string
beforeAll(async () => { dir = await mkdtemp(join(tmpdir(), 'fracta-infra3-')) })
afterAll(() => rm(dir, { recursive: true, force: true }))
const compose = async (body: string) => {
  const dockerComposePath = join(dir, 'docker-compose.yml')
  await writeFile(dockerComposePath, 'services:\n  db:\n    user: "999"\n' + body)
  return new InfraAgent(async () => false).run({
    target: { name: 'd', url: '', stack: [], infra: { dockerComposePath } },
    depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
}
const ports = (...items: string[]) => compose('    ports:\n' + items.map(i => `      - ${i}\n`).join(''))

describe('InfraAgent — porta presa em localhost não é exposição', () => {
  it.each([
    '"127.0.0.1:5432:5432"', '127.0.0.1:5432:5432/tcp', '"[::1]:5432:5432"', '"localhost:3306:3306"',
    '"127.0.0.1:${DB_PORT:-5433}:5432"', '"${BIND:-127.0.0.1}:6379:6379"',
  ])('não acusa %s', async (p) => { expect(await ports(p)).toEqual([]) })

  it('a presa em localhost não esconde a pública', async () => {
    const f = await ports('"127.0.0.1:5432:5432"', '"5433:5432"')
    expect(f).toHaveLength(1)
    expect(f[0].evidence).toContain('5433:5432')
  })
})

describe('InfraAgent — bancos, caches e filas publicados', () => {
  it.each([
    ['"3306:3306"', 'MySQL'], ['"27017:27017"', 'MongoDB'], ['"6379:6379"', 'Redis'], ['"9200:9200"', 'Elasticsearch'],
    ['"5672:5672"', 'RabbitMQ'], ['"15672:15672"', 'RabbitMQ'], ['"0.0.0.0:33060:3306"', 'MySQL'], ['"[::]:5432:5432"', 'PostgreSQL'],
    ['"${BIND}:5432:5432"', 'PostgreSQL'], ['"3300-3310:3300-3310"', 'MySQL'], ['"3306:3306" # local', 'MySQL'],
  ])('acusa %s como %s', async (p, nome) => {
    const f = await ports(p)
    expect(f).toHaveLength(1)
    expect(f[0].severity).toBe('high')
    expect(f[0].title).toContain(nome)
    expect(f[0].description).toContain('`ufw deny` NÃO bloqueia porta publicada pelo Docker')
    expect(f[0].recommendation).toContain('127.0.0.1:')
  })
  it('lista em linha e linha comentada', async () => {
    expect(await compose('    ports: ["3306:3306", "27017:27017"]\n')).toHaveLength(2)
    expect(await ports('"8080:80"\n      # - "5432:5432"')).toEqual([])
  })
})

describe('InfraAgent — id não depende da linha', () => {
  const body = '    ports:\n      - "5432:5432"\n    environment:\n      DB_PASSWORD: ficticia123\n'
  it('linha nova acima mantém os ids', async () => {
    const ids = async (b: string) => (await compose(b)).map(f => f.id)
    expect(await ids('    # novo\n    image: postgres\n' + body)).toEqual(await ids(body))
    expect(await ids(body)).toHaveLength(2)
  })
  it('a mesma variável em dois serviços gera ids distintos', async () => {
    const f = await compose(body + '  api:\n    environment:\n      DB_PASSWORD: outra-ficticia\n')
    expect(new Set(f.map(x => x.id)).size).toBe(3)
  })
})

it('compose em linha', async () => {
  const f = await compose('  a: { image: pg, ports: ["5432:5432"] }\n  b: { image: pg, ports: ["127.0.0.1:5433:5432"], environment: { U: "x:6379:6379" } }\n')
  expect(f.map(x => x.evidence).join()).toContain('5432:5432')
  expect(f).toHaveLength(1)
})
