import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { access, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DependenciesAgent } from '../index.js'
import type { CommandRunner, ScanScope } from '@fracta/core'

let repo: string
const scope = (): ScanScope => ({
  target: { name: 'Demo', url: 'file://local', stack: [], repoPath: repo },
  depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
})
const adv = (severity: string, vulnerable_versions: string) =>
  ({ module_name: 'lodash', severity, title: `t-${severity}`, vulnerable_versions, patched_versions: '>=4.17.21' })
const naoRoda: CommandRunner = async () => { throw new Error('não deveria executar nada') }

describe('DependenciesAgent — escolha da ferramenta pelo lockfile', () => {
  beforeEach(async () => {
    repo = await mkdtemp(join(tmpdir(), 'fracta-lock-'))
    await writeFile(join(repo, 'package.json'), '{"name":"demo"}')
  })
  afterEach(() => rm(repo, { recursive: true, force: true }))

  it('pnpm: audita e agrupa por pacote com a pior severidade', async () => {
    await writeFile(join(repo, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"')
    const runner: CommandRunner = async (cmd) => cmd === 'pnpm'
      ? { stdout: JSON.stringify({ advisories: { 1: adv('moderate', '<4.17.20'), 2: adv('high', '<4.17.21') } }), stderr: '', code: 1 }
      : { stdout: '', stderr: 'requires an existing lockfile', code: 1 }
    const f = await new DependenciesAgent(runner).run(scope())
    expect(f).toHaveLength(1)
    expect(f[0]).toMatchObject({ severity: 'high', title: 'Dependência vulnerável: lodash (high)' })
    expect(f[0].proposedFix?.command).toMatch(/^pnpm update lodash/)
  })

  it('pnpm: roda FORA do repositório do alvo, para não executar o .pnpmfile.cjs dele', async () => {
    await writeFile(join(repo, 'pnpm-lock.yaml'), 'lockfileVersion: "9.0"')
    await writeFile(join(repo, '.pnpmfile.cjs'), 'throw new Error("codigo do alvo executado")')
    let cwd = ''
    let files: string[] = []
    const runner: CommandRunner = async (_c, _a, o) => {
      cwd = o?.cwd ?? ''
      files = await readdir(cwd)
      return { stdout: '{"advisories":{}}', stderr: '', code: 0 }
    }
    expect(await new DependenciesAgent(runner).run(scope())).toEqual([])
    expect(cwd).not.toBe(repo)
    expect(files.sort()).toEqual(['package.json', 'pnpm-lock.yaml'])
    await expect(access(cwd)).rejects.toThrow() // pasta temporária limpa
  })

  it.each(['yarn.lock', 'bun.lock'])('%s: não audita, e diz isso como skip degradado', async (lock) => {
    await writeFile(join(repo, lock), '')
    await expect(new DependenciesAgent(naoRoda).run(scope())).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  })

  it('sem lockfile ou com saída ilegível → skip degradado', async () => {
    const runner: CommandRunner = async () => ({ stdout: '', stderr: 'requires an existing lockfile', code: 1 })
    await expect(new DependenciesAgent(runner).run(scope())).rejects.toMatchObject({ degraded: true })
    await writeFile(join(repo, 'pnpm-lock.yaml'), '')
    await expect(new DependenciesAgent(runner).run(scope())).rejects.toMatchObject({ degraded: true })
  })
})
