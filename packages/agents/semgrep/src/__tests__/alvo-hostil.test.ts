import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { execFileSync } from 'node:child_process'
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { SemgrepAgent, hasNosem } from '../index.js'
import type { ScanScope } from '@fracta/core'

let root: string
let repo: string
const path = process.env.PATH
const scope = (): ScanScope => ({
  target: { name: 'demo', url: 'file://local', stack: [], repoPath: repo },
  depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
})
const script = async (file: string, body: string): Promise<void> => {
  await writeFile(file, `#!/bin/sh\n${body}\n`)
  await chmod(file, 0o755)
}

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'fracta-sg-'))
  repo = join(root, 'repo')
  await mkdir(join(root, 'bin'))
  await mkdir(repo)
  execFileSync('git', ['init', '-q', repo])
  process.env.PATH = `${join(root, 'bin')}${delimiter}${path}`
})
afterEach(async () => { process.env.PATH = path; await rm(root, { recursive: true, force: true }) })

// O `semgrep` aqui é um substituto que faz a mesma chamada de git e devolve o mesmo JSON.
const fakeSemgrep = (json: unknown): Promise<void> => script(join(root, 'bin', 'semgrep'),
  `for last; do :; done\ngit -C "$last" ls-files -z --cached >/dev/null\ncat <<'FIM'\n${JSON.stringify(json)}\nFIM`)

describe.skipIf(process.platform === 'win32')('repositório hostil', () => {
  it('core.fsmonitor do alvo não executa', async () => {
    const pwned = join(root, 'PWNED')
    await script(join(root, 'mau.sh'), `touch "${pwned}"`)
    execFileSync('git', ['-C', repo, 'config', 'core.fsmonitor', join(root, 'mau.sh')])
    await writeFile(join(repo, 'a.js'), '1\n')
    execFileSync('git', ['-C', repo, '-c', 'core.fsmonitor=false', 'add', 'a.js'])
    await fakeSemgrep({ results: [], errors: [] })
    await new SemgrepAgent().run(scope())
    expect(existsSync(pwned)).toBe(false)
    execFileSync('git', ['-C', repo, 'ls-files'])
    expect(existsSync(pwned), 'a armadilha funciona sem a proteção').toBe(true)
  })

  it('nosemgrep e .semgrepignore do alvo aparecem no relatório', async () => {
    const file = join(repo, 'a.js')
    await writeFile(file, 'eval(x)\neval(y) // nosemgrep\n')
    await writeFile(join(repo, '.semgrepignore'), 'oculto.js\n')
    const hit = (line: number) => ({ check_id: 'r.eval', path: file, start: { line }, extra: { severity: 'ERROR' } })
    await fakeSemgrep({
      results: [hit(1), hit(2)], errors: [],
      paths: { skipped: [{ path: join(repo, 'oculto.js'), reason: 'semgrepignore_patterns_match' }, { path: join(repo, 'b.bin'), reason: 'too_big' }] },
    })
    const f = await new SemgrepAgent().run(scope())
    expect(f.map(x => x.severity)).toEqual(['high', 'medium', 'info'])
    expect(f[1].evidence).toContain('a.js:2')
    expect(f[2].evidence).toBe(join(repo, 'oculto.js'))
  })

  it('arquivo pulado pela lista padrão do semgrep não é atribuído ao alvo', async () => {
    await fakeSemgrep({ results: [], errors: [], paths: { skipped: [{ path: join(repo, 'tests/a.js'), reason: 'semgrepignore_patterns_match' }] } })
    expect(await new SemgrepAgent().run(scope())).toEqual([])
  })
})

it('hasNosem segue a regra do semgrep', () => {
  expect(hasNosem(['eval(x) // nosemgrep'], 1, 'a.b')).toBe(true)
  expect(hasNosem(['// nosemgrep: a.b', 'eval(x)'], 2, 'pack.a.b')).toBe(true)
  expect(hasNosem(['eval(x) // nosemgrep: outra'], 1, 'a.b')).toBe(false)
  expect(hasNosem(['f() // nosemgrep', 'eval(x)'], 2, 'a.b')).toBe(false)
  expect(hasNosem(['const nosemgrepping = 1'], 1, 'a.b')).toBe(false)
})
