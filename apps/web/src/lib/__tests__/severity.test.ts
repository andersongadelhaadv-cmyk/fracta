import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Finding } from '@fracta/core'
import { grade, type PassiveScanResult } from '@fracta/web-scan'
import { formatUrlCli } from '../../../../../packages/cli/src/url-cli-format'
import { CLI_DEMO } from '../sample-report'
import { chipStyle, countLabel, fixFor, plainTitle, splitFindings } from '../severity'

const finding = (f: Partial<Finding>): Finding => ({
  id: 'x', runId: 'r', agent: 'HEADERS Agent', category: 'security', severity: 'medium',
  title: 't', description: 'd', recommendation: 'r', createdAt: new Date(0), ...f,
})

describe('títulos em português claro', () => {
  it.each([
    ['Security header ausente: strict-transport-security', /conexão segura/],
    ['Cookie de sessão sem flags de segurança: sid', /Cookies de sessão/],
    ['CORS reflete origem arbitrária com credenciais', /logado/],
    ['CORS reflete origem arbitrária', /mais sites/],
    ['DMARC inválido em a.com: 2 registros', /duplicada/],
  ])('%s', (title, expected) => {
    expect(plainTitle(title)).not.toBe(title)
    expect(plainTitle(title)).toMatch(expected)
  })

  it('título desconhecido aparece como veio', () => {
    expect(plainTitle('A página analisada é de erro (HTTP 404)')).toBe('A página analisada é de erro (HTTP 404)')
  })
})

describe('correção única por achado', () => {
  it('conselho repetido aparece uma vez, com o cuidado', () => {
    expect(fixFor(finding({ recommendation: 'Responda 301.', proposedFix: { description: 'Responda 301.', riskOfApplying: 'PROPOSTA — não aplicada. Teste antes.' } })))
      .toEqual({ text: 'Responda 301.', caution: 'Teste antes.', command: undefined })
  })

  it('CSP ausente usa só a recomendação; DNS usa só o registro concreto', () => {
    const proposedFix = { description: 'proposta', riskOfApplying: 'PROPOSTA — confirme os remetentes.' }
    expect(fixFor(finding({ title: 'Content-Security-Policy ausente', proposedFix }))).toMatchObject({ text: 'r', caution: 'Confirme os remetentes.' })
    expect(fixFor(finding({ title: 'Content-Security-Policy ausente', proposedFix }))).not.toHaveProperty('example')
    expect(fixFor(finding({ agent: 'DNS Agent', proposedFix }))).toMatchObject({ text: 'proposta' })
  })

  it('exemplos de código saem um por linha', () => {
    const f = finding({ agent: 'COOKIE Check', proposedFix: { description: "Express:  a('x') .  Next.js:  b('x') .", riskOfApplying: '' } })
    expect(fixFor(f)).toMatchObject({ text: 'r', example: "Express: a('x')\nNext.js: b('x')", caution: undefined })
  })

  it('informativo fica separado, e o que o dono não controla não pede correção', () => {
    const server = finding({ severity: 'info', title: 'Server header presente (informativo): server' })
    expect(splitFindings([finding({}), server])).toMatchObject({ toFix: [{ severity: 'medium' }], toKnow: [{ severity: 'info' }] })
    expect(fixFor(server)).toBeNull()
  })
})

describe('etiquetas', () => {
  it('fundo e borda são CSS válido', () => {
    expect(chipStyle('var(--sev-high)').background).toBe('color-mix(in srgb, var(--sev-high) 10%, transparent)')
    expect([countLabel('high', 1), countLabel('medium', 4)]).toEqual(['1 alto', '4 médios'])
  })

  it('nenhum arquivo cola transparência no fim de uma variável CSS', () => {
    const src = join(__dirname, '../..')
    const bad = readdirSync(src, { recursive: true, encoding: 'utf8' })
      .filter((f) => /\.(tsx|css)$/.test(f))
      .filter((f) => /var\(--[\w-]+\)(?:[0-9a-f]{2}\b|\]\/\d)|-(?:accent|text|border|muted)\/\d/.test(readFileSync(join(src, f), 'utf8')))
    expect(bad).toEqual([])
  })
})

describe('demonstração de /mcp', () => {
  it('cada linha é a do formatador do CLI, e a nota é a do grader', () => {
    const SEV = { ALTO: 'high', MÉDIO: 'medium', BAIXO: 'low', INFO: 'info' } as const
    const findings = CLI_DEMO.findings.map(([level, title]) => finding({ severity: SEV[level], title }))
    const result: PassiveScanResult = { url: 'https://example.com/', findings, ...grade(findings), verdict: 'ok', checks: [], scannedAt: '' }
    const lines = formatUrlCli(result).split('\n')
    expect(lines).toEqual(expect.arrayContaining([
      CLI_DEMO.header, CLI_DEMO.grade, ...CLI_DEMO.findings.map(([level, title]) => `${level.padEnd(8)} ${title}`),
    ]))
  })
})
