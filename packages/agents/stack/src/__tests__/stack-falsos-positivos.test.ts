import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { StackAgent } from '../index.js'

let repo: string
beforeEach(async () => { repo = await mkdtemp(join(tmpdir(), 'fracta-stack3-')) })
afterEach(() => rm(repo, { recursive: true, force: true }))
const scan = async (files: Record<string, string>) => {
  for (const [p, c] of Object.entries(files)) {
    await mkdir(dirname(join(repo, p)), { recursive: true })
    await writeFile(join(repo, p), c)
  }
  return new StackAgent().run({
    target: { name: 'd', url: '', stack: [], repoPath: repo }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
}
const count = async (title: string, code: string, file = 'src/a.ts') =>
  (await scan({ [file]: code })).filter(f => f.title.startsWith(title)).length

describe('detecção de NestJS', () => {
  it('main.ts de Vue não é NestJS', async () => {
    expect(await scan({
      'package.json': '{"dependencies":{"vue":"3"}}',
      'src/main.ts': "import { createApp } from 'vue'\ncreateApp({}).mount('#app')",
    })).toEqual([])
  })
  it('import de @nestjs/ sem package.json continua valendo', async () => {
    const f = await scan({ 'src/main.ts': "import {\n  NestFactory,\n} from '@nestjs/core'\nNestFactory.create(A)" })
    expect(f.map(x => x.title).join()).toMatch(/Helmet.*ValidationPipe.*throttler/)
  })
  it('monorepo: acusa o main.ts do backend, não o do front', async () => {
    const f = await scan({
      'api/package.json': '{"dependencies":{"@nestjs/core":"10"}}',
      'api/src/main.ts': "import { NestFactory } from '@nestjs/core'",
      'web/src/main.ts': "import { createApp } from 'vue'",
    })
    const helmet = f.find(x => x.title.startsWith('Helmet'))
    expect(helmet?.evidence).toContain('api/src/main.ts')
    expect(helmet?.evidence).not.toContain('web/')
  })
})

describe('CORS', () => {
  it.each([
    'prisma.lead.findMany({ select: { id: true, origin: true } })',
    'const leadSelect = { id: true, origin: true } satisfies Prisma.LeadSelect',
    'const f: Prisma.LeadSelect = { origin: true }',
    'const filtro = { origin: true }',
    "import cors from 'cors'\nconst leadSelect = { origin: true }\napp.use(cors(opcoes))",
    'app.use(cors(async (req, cb) => { await db.lead.findMany({ select: { origin: true } }) }))',
  ])('não acusa: %s', async (code) => { expect(await count('CORS permissivo', code)).toBe(0) })

  it.each([
    "app.use(cors({ origin: '*' }))",
    'app.enableCors({\n  methods: ["GET"],\n  origin: true,\n})',
    'NestFactory.create(AppModule, { cors: { origin: true } })',
    "new Server(http, { cors: { origin: '*' } })",
    'app.register(cors, { origin: true })',
    "app.register(\n  require('@fastify/cors'),\n  { origin: true },\n)",
    "const corsOptions = { origin: '*' }",
    "const opcoes = { origin: '*' }\napp.use(cors(opcoes))",
    'const o: X = { origin: true, credentials: true }',
    'app.use(cors((req, cb) => cb(null, { origin: true })))',
    'const re = /[`\'"]/g\napp.use(cors({ origin: true }))',
    "const headers = { 'Access-Control-Allow-Origin': '*' }",
    // Opções montadas longe do cors():
    "const base = { origin: '*' }; app.use(cors({ ...base, methods: ['GET'] }))",
    "let options\noptions = { origin: '*', methods: 'GET' }\napp.use(cors(options))",
    "class A { private opts = { origin: '*' }; f() { app.use(cors(this.opts)) } }",
    "function opts() { return { origin: true } }\napp.use(cors(opts()))",
    "export const httpOptions = { origin: '*' }",
    "export const httpOptions = { origin: true, methods: 'GET' }",
  ])('acusa: %s', async (code) => { expect(await count('CORS permissivo', code)).toBe(1) })

  it('arquivo de configuração de CORS', async () => {
    expect(await count('CORS permissivo', "export default { origin: '*' }", 'config/cors.ts')).toBe(1)
  })
})

describe('$queryRawUnsafe', () => {
  it.each([
    'p.$queryRawUnsafe("SELECT * FROM u WHERE id = $1", id)',
    'p.$queryRawUnsafe<User[]>(\n  `SELECT * FROM u\n   WHERE id = $1 AND f(x) = $2`,\n  id, a + b,\n)',
    'p.$executeRawUnsafe("VACUUM")',
    "p.$queryRawUnsafe('SELECT \\'a\\', (1)', ...params)",
  ])('não acusa texto literal: %s', async (code) => { expect(await count('Risco de SQL', code)).toBe(0) })
  it.each([
    'p.$queryRawUnsafe(`SELECT * FROM u WHERE id = ${id}`)',
    'p.$queryRawUnsafe("SELECT * FROM u WHERE id = " + id, x)',
    'p.$queryRawUnsafe("SELECT * FROM u WHERE a = $1 ORDER BY " + col + " LIMIT 1", a)',
    'p.$queryRawUnsafe(sql, id)',
    'p.$queryRawUnsafe(cond ? "a" : b)',
    'p.$queryRawUnsafe("a".concat(id))',
  ])('acusa: %s', async (code) => { expect(await count('Risco de SQL', code)).toBe(1) })
})

describe('NEXT_PUBLIC_', () => {
  const T = 'Segredo exposto'
  it.each([
    'SUPABASE_ANON_KEY', 'SUPABASE_PUBLISHABLE_KEY', 'SUPABASE_PUBLISHABLE_DEFAULT_KEY', 'RECAPTCHA_SITE_KEY', 'HCAPTCHA_SITE_KEY',
    'HCAPTCHA_SITEKEY', 'TURNSTILE_SITE_KEY', 'GOOGLE_MAPS_API_KEY', 'GOOGLE_MAPS_KEY', 'FIREBASE_API_KEY', 'POSTHOG_KEY',
    'MAPBOX_TOKEN', 'MAPBOX_ACCESS_TOKEN', 'SENTRY_DSN', 'GA_ID', 'GTM_ID', 'WALLETCONNECT_PROJECT_ID', 'SUPABASE_ANON_KEY_DEV',
  ])('chave pública por projeto não é segredo: %s', async (n) => {
    expect(await scan({
      '.env.example': `NEXT_PUBLIC_${n}=valor`,
      'next.config.js': `module.exports={env:{A:process.env.NEXT_PUBLIC_${n}}}`,
    })).toEqual([])
  })
  it.each([
    'SUPABASE_SERVICE_ROLE_KEY=x', 'SUPABASE_SERVICE_ROLE=x', 'RECAPTCHA_SECRET_KEY=x', 'FIREBASE_PRIVATE_KEY=x', 'STRIPE_SECRET_KEY=x',
    'SENTRY_AUTH_TOKEN=x', 'OPENAI_API_KEY=x', 'POSTHOG_PERSONAL_API_KEY=x', 'MAPBOX_TOKEN=sk.ficticio', 'GOOGLE_MAPS_SECRET=x',
  ])('continua acusando %s', async (n) => { expect(await count(T, `NEXT_PUBLIC_${n}`, '.env.example')).toBe(1) })
})

describe('linguagem não suportada', () => {
  const py = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`app/m${i}.py`, 'x = 1']))
  it('repo só Python → skip degradado com o motivo', async () => {
    await expect(scan({ ...py(1), 'config.json': '{}' })).rejects.toMatchObject({
      name: 'SkippedCheck', degraded: true, motivo: expect.stringMatching(/só analisa JS\/TS.*Python \(1\)/),
    })
  })
  it('sem JS/TS mas com achado em .env → mantém o achado e avisa que o código não foi testado', async () => {
    const f = await scan({ ...py(1), '.env.example': 'NEXT_PUBLIC_API_SECRET=x' })
    expect(f.map(x => x.severity)).toEqual(['high', 'info'])
    // Este trecho do título é o que tira a categoria de "verificada" no scorecard.
    expect(f[1].title).toContain('não testado')
  })
  it('misto: avisa com muitos arquivos de outra linguagem, cala com poucos', async () => {
    const js = Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`src/m${i}.ts`, 'export {}']))
    expect(await scan({ ...js, ...py(2), 'venv/lib/a.py': '', 'vendor/b.go': '' })).toEqual([])
    const parcial = await scan(py(10))
    expect(parcial.map(f => f.title)).toEqual(['Análise parcial: só os arquivos JS/TS foram lidos'])
    expect(parcial[0].description).toContain('Python (10)')
    expect((await scan(py(20))).map(f => f.title)).toEqual(['Maior parte do código não testado: só JS/TS foi lido'])
  })
})

describe('id não depende da linha', () => {
  const files = (prefix: string) => ({
    'prisma/schema.prisma': 'model User {\n  id String\n  tenantId String\n}',
    'src/a.ts': prefix + [
      'p.$queryRawUnsafe("x" + id)', 'p.$queryRaw("y" + id)', "app.use(cors({ origin: '*' }))",
      "const k = 'sk_" + "live_FICTICIO0000'", '\n'.repeat(20) + 'prisma.user.findMany({ take: 1 })',
    ].join('\n'),
  })
  it('linha nova acima mantém todos os ids', async () => {
    const antes = (await scan(files(''))).map(f => f.id)
    expect(antes).toHaveLength(5)
    expect((await scan(files('// novo\n\n'))).map(f => f.id)).toEqual(antes)
  })
  it('ocorrência idêntica não herda o id; trecho alterado muda o id', async () => {
    const cors = "app.use(cors({ origin: '*' }))\n"
    const [um] = await scan({ 'src/a.ts': cors })
    const dois = await scan({ 'src/a.ts': cors + cors })
    expect(dois.map(f => f.id)).toContain(um.id)
    expect(new Set(dois.map(f => f.id)).size).toBe(2)
    const [outro] = await scan({ 'src/a.ts': "app.use(cors({ origin: '*', credentials: true }))\n" })
    expect(outro.id).not.toBe(um.id)
  })
})
