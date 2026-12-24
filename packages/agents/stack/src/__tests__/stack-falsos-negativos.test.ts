import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { StackAgent } from '../index.js'

let repo: string
beforeEach(async () => { repo = await mkdtemp(join(tmpdir(), 'fracta-stack2-')) })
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
const CHAVE = 'sk_live_' + 'FICTICIO0000'

describe('StackAgent — falsos negativos', () => {
  it.each([
    'p.$queryRawUnsafe<User[]>("select " + id)',
    'p.$queryRawUnsafe<Array<{ id: string; n: number }>>(\n  "select " + id)',
    'p.$queryRaw<User[]>("select " + id)',
  ])('acusa SQL raw com genérico: %s', async (code) => {
    const f = await scan({ 'src/db.ts': code })
    expect(f.filter(x => x.title.startsWith('Risco de SQL injection'))).toHaveLength(1)
  })
  it('tagged template com genérico segue seguro', async () => {
    const f = await scan({ 'src/db.ts': 'const x = p.$queryRaw<User[]>`select ${id}`; foo(a + b)' })
    expect(f.filter(x => x.title.startsWith('Risco de SQL injection'))).toEqual([])
  })
  it('sk_live_ fora de src/ é acusada e mascarada; chave de teste fora de src/ não', async () => {
    const f = await scan({ 'app/api/route.ts': `const k = '${CHAVE}'`, 'lib/x.ts': "const k = 'sk_" + "test_FICTICIO0000'" })
    const keys = f.filter(x => x.title.startsWith('Chave de provider'))
    expect(keys.map(k => k.location?.file)).toEqual(['app/api/route.ts'])
    expect(JSON.stringify(keys)).not.toContain(CHAVE)
  })
})
