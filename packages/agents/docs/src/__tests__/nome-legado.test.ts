import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DocsAgent } from '../index.js'

let repo: string
beforeEach(async () => { repo = await mkdtemp(join(tmpdir(), 'fracta-docs2-')) })
afterEach(() => rm(repo, { recursive: true, force: true }))
const isLegacy = async (name: string) => {
  await writeFile(join(repo, name), '# T\n')
  const f = await new DocsAgent(repo).run({
    target: { name: 'd', url: '', stack: [] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
  return f.some(x => x.title.startsWith('Arquivo com nome legado'))
}

describe('DocsAgent — nome legado casa palavra inteira', () => {
  it.each(['threshold.md', 'scaffolding.md', 'marigold.md', 'household-golden.md', 'legacyless.md'])(
    'não acusa %s', async (n) => { expect(await isLegacy(n)).toBe(false) })
  it.each(['old.md', 'setup_old.md', 'setup-OLD.md', 'setupOld.md', 'old2024.md', 'LEGACY.md', 'legacy-api.md', 'api.deprecated.md', 'guia-antigo.md', 'backup.md', 'api-v1.md'])(
    'acusa %s', async (n) => { expect(await isLegacy(n)).toBe(true) })
})
