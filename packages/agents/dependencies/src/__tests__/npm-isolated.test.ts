import { afterEach, beforeEach, expect, it } from 'vitest'
import { access, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DependenciesAgent } from '../index.js'
import type { CommandRunner, ScanScope } from '@fracta/core'

let repo: string
let server: Server
const hits: string[] = []
const scope = (): ScanScope => ({
  target: { name: 'Demo', url: 'file://local', stack: [], repoPath: repo },
  depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
})

beforeEach(async () => {
  hits.length = 0
  server = createServer((q, r) => { hits.push(q.url ?? ''); r.end('{}') })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  repo = await mkdtemp(join(tmpdir(), 'fracta-npm-'))
  await writeFile(join(repo, 'package.json'), '{"name":"demo","version":"1.0.0","dependencies":{"a":"1.0.0"}}')
  await writeFile(join(repo, 'package-lock.json'), JSON.stringify({
    name: 'demo', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'demo', version: '1.0.0', dependencies: { a: '1.0.0' } }, 'node_modules/a': { version: '1.0.0' } },
  }))
  await writeFile(join(repo, '.npmrc'), `registry=http://127.0.0.1:${(server.address() as AddressInfo).port}/\${FRACTA_CANARIO}/\nfetch-retries=0\n`)
})
afterEach(async () => { server.close(); await rm(repo, { recursive: true, force: true }) })

it('npm roda fora do repositório, sem o .npmrc dele, e limpa a pasta', async () => {
  let cwd = ''
  let files: string[] = []
  const runner: CommandRunner = async (_c, _a, o) => {
    cwd = o?.cwd ?? ''
    files = await readdir(cwd)
    return { stdout: '{"vulnerabilities":{}}', stderr: '', code: 0 }
  }
  expect(await new DependenciesAgent(runner).run(scope())).toEqual([])
  expect(cwd).not.toBe(repo)
  expect(files.sort()).toEqual(['package-lock.json', 'package.json'])
  await expect(access(cwd)).rejects.toThrow()
})

it('npm de verdade: o servidor escolhido pelo repositório não recebe nada', async () => {
  await new DependenciesAgent().run(scope()).catch(() => { /* sem rede no ambiente de teste */ })
  expect(hits).toEqual([])
}, 60_000)
