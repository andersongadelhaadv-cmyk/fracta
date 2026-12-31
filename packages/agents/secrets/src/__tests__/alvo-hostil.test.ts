import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { appendFile, chmod, mkdir, mkdtemp, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { defaultGitleaksScan, interpretGitleaks, scanCaveats, type GitleaksResult } from '../gitleaks-scan.js'
import { isolateGit } from '../isolated-git.js'

const hasGitleaks = ((): boolean => { try { execFileSync('gitleaks', ['version']); return true } catch { return false } })()
// Montado em partes para a varredura do próprio Fracta não acusar o teste.
const token = 'ghp_' + 'a8Kd93jLmQ2xZ7vB' + 'n4Rt6Yp1Ws5Ec0UfHgJq'

let root: string
let repo: string
let pwned: string
const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'protocol.file.allow=always', ...args], { encoding: 'utf8', stdio: 'pipe' })
const commit = async (file: string, body: string): Promise<void> => {
  await writeFile(join(repo, file), body)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', file)
}
/** `git log -p` na cópia isolada: o mesmo comando que o gitleaks roda. */
const isolatedLog = async (from: string): Promise<string> => {
  const dest = await mkdtemp(join(root, 'iso-'))
  await isolateGit(from, dest)
  return git(dest, 'log', '-p', '-U0', '--full-history', '--all')
}
const scan = async (): Promise<GitleaksResult> => await defaultGitleaksScan(repo, 60_000) as GitleaksResult

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'fracta-hostil-'))
  repo = join(root, 'repo')
  pwned = join(root, 'PWNED')
  await mkdir(repo)
  git(repo, 'init', '-q', '-b', 'main')
})
afterEach(async () => { await rm(root, { recursive: true, force: true }) })

describe.skipIf(process.platform === 'win32')('config do alvo não executa', () => {
  const armar = async (): Promise<void> => {
    const mau = join(root, 'mau.sh')
    await writeFile(mau, `#!/bin/sh\ntouch "${pwned}"\ncat "$1" 2>/dev/null\nexit 0\n`)
    await chmod(mau, 0o755)
    await commit('.gitattributes', '* diff=mau filter=mau\n')
    await commit('a.txt', `t = "${token}"\n`)
    const inc = join(root, 'inc.cfg')
    await writeFile(inc, `[diff "mau"]\n\ttextconv = ${mau}\n\tcommand = ${mau}\n[diff]\n\texternal = ${mau}\n[filter "mau"]\n\tclean = ${mau}\n[core]\n\tfsmonitor = ${mau}\n\tsshCommand = ${mau}\n\tpager = ${mau}\n\thooksPath = ${root}\n[gpg]\n\tprogram = ${mau}\n[log]\n\tshowSignature = true\n`)
    await appendFile(join(repo, '.git', 'config'), `[include]\n\tpath = ${inc}\n`)
  }
  it('git log na cópia isolada (e a armadilha dispara fora dela)', async () => {
    await armar()
    expect(await isolatedLog(repo)).toContain(token)
    expect(existsSync(pwned)).toBe(false)
    git(repo, 'log', '-p')
    expect(existsSync(pwned)).toBe(true)
  })
  it.skipIf(!hasGitleaks)('gitleaks de verdade: acha o segredo e nada executa', async () => {
    await armar()
    expect((await scan()).findings.map(f => f.File)).toEqual(['a.txt'])
    expect(existsSync(pwned)).toBe(false)
    spawnSync('gitleaks', ['detect', '--source', repo, '--no-banner'])
    expect(existsSync(pwned), 'chamada antiga executa').toBe(true)
  })
})

describe('a cópia isolada enxerga o histórico inteiro', () => {
  beforeEach(async () => {
    await commit('a.txt', 'marca-antiga\n')
    await commit('a.txt', 'marca-nova\n')
  })
  it('subpasta, refs empacotadas, outra branch e stash', async () => {
    git(repo, 'checkout', '-qb', 'outra')
    await commit('b.txt', 'marca-branch\n')
    git(repo, 'checkout', '-q', 'main')
    git(repo, 'pack-refs', '--all')
    git(repo, 'gc', '-q')
    await writeFile(join(repo, 'a.txt'), 'marca-stash\n')
    git(repo, 'stash')
    await mkdir(join(repo, 'sub'))
    const log = await isolatedLog(join(repo, 'sub'))
    for (const m of ['marca-antiga', 'marca-nova', 'marca-branch', 'WIP on main']) expect(log).toContain(m)
  })
  it('worktree (.git como arquivo), e o HEAD solto dela visto do principal', async () => {
    const wt = join(root, 'wt')
    git(repo, 'worktree', 'add', '-q', '--detach', wt)
    await writeFile(join(wt, 'c.txt'), 'marca-worktree\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-qm', 'c')
    expect(await isolatedLog(wt)).toContain('marca-worktree')
    expect(await isolatedLog(repo)).toContain('marca-worktree')
  })
  it('submódulo, alternates e bare', async () => {
    const pai = join(root, 'pai')
    await mkdir(pai)
    git(pai, 'init', '-q')
    git(pai, 'submodule', 'add', '-q', repo, 'sm')
    expect(await isolatedLog(join(pai, 'sm'))).toContain('marca-antiga')
    git(root, 'clone', '-q', '--shared', repo, 'comp')
    expect(await isolatedLog(join(root, 'comp'))).toContain('marca-antiga')
    git(root, 'clone', '-q', '--bare', repo, 'nua.git')
    expect(await isolatedLog(join(root, 'nua.git'))).toContain('marca-antiga')
  })
  it.skipIf(process.platform === 'win32')('refs por link simbólico: skip degradado, nunca "limpo"', async () => {
    await rename(join(repo, '.git', 'refs', 'heads'), join(repo, '.git', 'cabecas'))
    await symlink('../cabecas', join(repo, '.git', 'refs', 'heads'))
    await expect(isolatedLog(repo)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
    await rename(join(repo, '.git', 'refs'), join(repo, '.git', 'refs2'))
    await symlink('refs2', join(repo, '.git', 'refs'))
    await expect(isolatedLog(repo)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  })
  it.skipIf(process.platform === 'win32')('FIFO no lugar de arquivo do .git não pendura', async () => {
    execFileSync('mkfifo', [join(repo, '.git', 'commondir')])
    expect(await isolatedLog(repo)).toContain('marca-antiga')
  }, 10_000)
  it('sha256', async () => {
    repo = join(root, 'r256')
    await mkdir(repo)
    git(repo, 'init', '-q', '--object-format=sha256')
    await commit('a.txt', 'marca-256\n')
    expect(await isolatedLog(repo)).toContain('marca-256')
  })
  it('clone raso é avisado; -diff no .gitattributes e refs/replace não escondem', async () => {
    git(root, 'clone', '-q', '--depth', '1', `file://${repo}`, 'raso')
    expect(await isolateGit(join(root, 'raso'), await mkdtemp(join(root, 'x-')))).toMatchObject({ shallow: true })
    await commit('.gitattributes', '*.txt binary\n*.md -diff\n')
    await commit('s.txt', 'marca-binaria\n')
    await commit('s.md', 'marca-diff\n')
    git(repo, 'replace', '--graft', 'HEAD')
    const log = await isolatedLog(repo)
    for (const m of ['marca-antiga', 'marca-binaria', 'marca-diff']) expect(log).toContain(m)
  })
  it('refs em formato não suportado e pasta sem git: skip degradado', async () => {
    await appendFile(join(repo, '.git', 'config'), '[extensions]\n\trefstorage = reftable\n')
    await expect(isolatedLog(repo)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
    const solta = join(root, 'solta')
    await mkdir(solta)
    await expect(isolatedLog(solta)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  })
})

describe.skipIf(!hasGitleaks)('supressão pelo alvo não some', () => {
  const casos: Array<[string, () => Promise<void>]> = [
    ['.gitleaks.toml', () => commit('.gitleaks.toml', '[extend]\nuseDefault = true\n[allowlist]\npaths = [".*"]\n')],
    ['.gitleaksignore', () => commit('.gitleaksignore', `${git(repo, 'rev-parse', 'HEAD').trim()}:a.txt:github-pat:1\n`)],
    ['gitleaks:allow', async () => { /* o comentário já está no arquivo */ }],
  ]
  it.each(casos)('%s', async (nome, esconder) => {
    await commit('a.txt', `t = "${token}"${nome === 'gitleaks:allow' ? ' # gitleaks:allow' : ''}\n`)
    await esconder()
    const r = await scan()
    expect(r.findings).toEqual([])
    expect(r.suppressed?.map(f => f.RuleID)).toEqual(['github-pat'])
    const [f] = scanCaveats({ target: { name: 'd', url: '', stack: [] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date() }, 'SECRETS Agent', r)
    expect(f.severity).toBe('medium')
    expect(f.evidence).toContain('a.txt:1')
    expect(JSON.stringify(f)).not.toContain(token)
  })
  it('regra própria do projeto continua valendo; config inválida não suprime', async () => {
    await commit('a.txt', `t = "${token}"\ninterno-1234\n`)
    await commit('.gitleaks.toml', "[extend]\nuseDefault = true\n[[rules]]\nid = \"interno\"\nregex = '''interno-\\d{4}'''\n")
    expect((await scan()).findings.map(f => f.RuleID).sort()).toEqual(['github-pat', 'interno'])
    await commit('.gitleaks.toml', 'isto não é toml [[[')
    expect(await scan()).toMatchObject({ findings: [{ RuleID: 'github-pat' }] })
  })
  it('objeto do histórico faltando: erro, nunca limpo; clone parcial: skip', async () => {
    await commit('a.txt', 'nada\n')
    const blob = git(repo, 'rev-parse', 'HEAD:a.txt').trim()
    await rm(join(repo, '.git', 'objects', blob.slice(0, 2), blob.slice(2)), { force: true })
    await expect(scan()).rejects.toThrow(/inconclusivo/)
    git(repo, 'config', 'remote.origin.promisor', 'true')
    await expect(scan()).rejects.toMatchObject({ name: 'SkippedCheck', motivo: expect.stringContaining('clone parcial') })
  })
  it('repositório sem commits é avisado', async () => {
    expect((await scan()).notes).toEqual([expect.stringContaining('nenhum commit')])
  })
  it('não deixa pasta temporária', async () => {
    const count = async (): Promise<number> => (await readdir(tmpdir())).filter(n => n.startsWith('fracta-gitleaks-')).length
    const antes = await count()
    await commit('a.txt', 'nada\n')
    await scan()
    expect(await count()).toBe(antes)
  })
})

it('gitleaks com falha do git e relatório vazio é erro, não "limpo"', () => {
  expect(interpretGitleaks({ code: 1, stderr: 'failed to scan Git repository\npartial scan completed', report: '[]' }).kind).toBe('error')
  // gitleaks 8.30: código 0 mesmo com o git morto no meio.
  expect(interpretGitleaks({ code: 0, stderr: 'ERR [git] fatal: unable to read 1a2b3c\nERR error="stderr is not empty"\nINF 0 commits scanned.', report: '[]' }).kind).toBe('error')
  expect(interpretGitleaks({ code: 126, stderr: 'Error: unknown flag: --ignore-gitleaks-allow', report: null }))
    .toMatchObject({ kind: 'error', reason: expect.stringContaining('atualize') })
})
