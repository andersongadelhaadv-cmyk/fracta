import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ComplianceAgent } from '../index.js'

let repo: string
beforeEach(async () => { repo = await mkdtemp(join(tmpdir(), 'fracta-compl2-')) })
afterEach(() => rm(repo, { recursive: true, force: true }))
const scan = async (code: string) => {
  await writeFile(join(repo, 'a.ts'), code)
  return new ComplianceAgent().run({
    target: { name: 'd', url: '', stack: [], repoPath: repo }, depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
}
const logs = async (code: string) => (await scan(code)).filter(f => / em log/.test(f.title))

describe('ComplianceAgent — nome correto do dado', () => {
  it.each([
    ['cpf', 'Possível dado pessoal de alto risco em log'],
    ['cnis', 'Possível dado pessoal de alto risco em log'],
    ['processo', 'Possível dado pessoal de alto risco em log'],
    ['prontuario', 'Possível dado sensível em log'],
    ['senha', 'Possível credencial em log'],
  ])('%s → %s', async (campo, titulo) => {
    const [f] = await logs(`console.log(user.${campo})\n`)
    expect(f.title).toContain(titulo)
    expect(f.severity).toBe('high')
  })

  it('CNPJ em log não é acusado como dado pessoal', async () => {
    expect(await scan('console.log("oi", user.cnpj)\n')).toEqual([])
  })

  it('nenhum texto chama CPF ou processo criminal de dado sensível', async () => {
    const f = await scan('// cpf\nconst r = prisma.user.findMany({ take: 1 })\nconsole.log(user.cpf)\n')
    expect(f.length).toBeGreaterThanOrEqual(3)
    expect(JSON.stringify(f)).not.toMatch(/são dado sensível|é dado sensível|responsabilização agravada/i)
  })
})

describe('ComplianceAgent — id não depende da linha', () => {
  const code = 'console.log(user.cpf)\nconst r = prisma.user.findMany({ take: 1 })\n'
  const ids = async (c: string) => (await scan(c)).map(f => f.id).sort()

  it('linha nova acima mantém os ids', async () => {
    expect(await ids('// comentário novo\n\n' + code)).toEqual(await ids(code))
  })
  it('segunda ocorrência idêntica tem id próprio e preserva o da primeira', async () => {
    const [um] = await logs(code)
    const dois = await logs(code + 'console.log(user.cpf)\n')
    expect(dois.map(f => f.id)).toContain(um.id)
    expect(new Set(dois.map(f => f.id)).size).toBe(2)
  })
})
