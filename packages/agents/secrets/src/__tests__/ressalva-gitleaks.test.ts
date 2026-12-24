import { it, expect } from 'vitest'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SecretsAgent } from '../index.js'
import { SkippedCheck } from '@fracta/core'

it('gitleaks ausente + só falta de .env.example: mantém o skip degradado, com a higiene no motivo', async () => {
  const repo = await mkdtemp(join(tmpdir(), 'fracta-sec-'))
  try {
    await writeFile(join(repo, '.gitignore'), '.env\n')
    const agent = new SecretsAgent(async () => { throw new SkippedCheck('gitleaks não encontrado') })
    await expect(agent.run({
      target: { name: 'd', url: '', stack: [], repoPath: repo }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
    })).rejects.toMatchObject({ degraded: true, motivo: 'gitleaks não encontrado. Higiene: Sem .env.example' })
  } finally {
    await rm(repo, { recursive: true, force: true })
  }
})
