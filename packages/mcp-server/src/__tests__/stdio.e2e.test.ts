import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { spawn, type ChildProcess } from 'node:child_process'
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'tsup'

/** Servidor MCP de verdade, em processo separado: só assim dá para olhar o stdout cru. */
const pkgDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
// Dentro do pacote, para o bundle achar as dependências externas em node_modules.
const outDir = join(pkgDir, 'node_modules', '.fracta-e2e')

let work: string
let server: ChildProcess
let internal: Server
let internalUrl = ''
let hits = 0
let nextId = 0
const notJson: string[] = []
const waiting = new Map<number, (m: { result: ToolResult }) => void>()

interface ToolResult { isError?: boolean; content: Array<{ text: string }> }

function rpc(method: string, params: unknown): Promise<{ result: ToolResult }> {
  const id = ++nextId
  return new Promise(resolve => {
    waiting.set(id, resolve)
    server.stdin!.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n')
  })
}
const call = async (name: string, args: object) => (await rpc('tools/call', { name, arguments: args })).result

beforeAll(async () => {
  internal = createServer((_req, res) => { hits++; res.end('interno') })
  await new Promise<void>(r => internal.listen(0, '127.0.0.1', r))
  internalUrl = `http://127.0.0.1:${(internal.address() as AddressInfo).port}`

  work = await mkdtemp(join(tmpdir(), 'fracta-mcp-'))
  for (const repo of ['a/app', 'b/app']) await mkdir(join(work, repo, '.git'), { recursive: true })
  await writeFile(join(work, 'targets.yaml'), [
    'targets:',
    `  typo: {url: "${internalUrl}", agents: ["HEADER Agent"]}`,
    `  interno: {url: "${internalUrl}", agents: ["HEADERS Agent"]}`,
  ].join('\n'))

  await build({
    config: join(pkgDir, 'tsup.config.ts'), entry: { index: join(pkgDir, 'src/index.ts') },
    outDir, clean: true, silent: true,
  })
  server = spawn(process.execPath, [join(outDir, 'index.js')], {
    cwd: work,
    env: { ...process.env, TARGETS_CONFIG: join(work, 'targets.yaml'), FRACTA_STATE: join(work, 's.db') },
  })
  let buf = ''
  server.stdout!.on('data', d => {
    buf += d
    for (let i = buf.indexOf('\n'); i >= 0; i = buf.indexOf('\n')) {
      const line = buf.slice(0, i)
      buf = buf.slice(i + 1)
      try { const m = JSON.parse(line); waiting.get(m.id)?.(m) } catch { notJson.push(line) }
    }
  })
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } })
}, 60_000)

afterAll(async () => {
  server?.kill()
  internal?.close()
  await rm(work, { recursive: true, force: true })
  await rm(outDir, { recursive: true, force: true })
})

describe('MCP por stdio', () => {
  it('scan_repo: stdout só com JSON-RPC, checks pulados citados e um relatório por execução', async () => {
    const textos = []
    for (const repo of ['a/app', 'b/app', 'a/app']) textos.push((await call('scan_repo', { path: join(work, repo) })).content[0].text)
    expect(notJson).toEqual([])
    expect(textos[0]).toMatch(/Checks que NÃO rodaram[\s\S]*DEPENDENCIES Agent \(pulado\)/)
    expect((await readdir(join(work, 'fracta-reports'))).filter(f => f.endsWith('.md'))).toHaveLength(3)
  }, 60_000)

  it.each([
    ['nao_existe', {}, /desconhecida/],
    ['scan_repo', { path: '/nao/existe' }, /não encontrado/],
    ['scan_target', { target: 'fantasma' }, /não encontrado/],
    ['scan_target', { target: 'typo' }, /HEADER Agent/],
    ['scan_target', { target: 'interno', depth: 'xyz' }, /depth/],
    ['get_findings', { target: 'repo-scan', severity: 'hihg' }, /hihg/],
    ['generate_report', { target: 'nunca-escaneado' }, /Nenhum scan/],
  ])('erro em %s %j vem com isError', async (name, args, msg) => {
    const r = await call(name, args)
    expect(r.isError).toBe(true)
    expect(r.content[0].text).toMatch(msg)
  }, 30_000)

  it('check_headers por URL solta não toca host interno; o mesmo host declarado no targets.yaml sim', async () => {
    hits = 0
    const solta = await call('check_headers', { target: internalUrl })
    expect(solta.isError).toBe(true)
    expect(hits).toBe(0)

    const declarada = await call('check_headers', { target: 'interno' })
    expect(declarada.isError).toBeUndefined()
    expect(hits).toBeGreaterThan(0)
  }, 30_000)
})
