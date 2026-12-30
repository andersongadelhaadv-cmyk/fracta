import { describe, expect, it } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import matter from 'gray-matter'
import type { Finding } from '@fracta/core'
import { ENGINE_VERSION, grade, type PassiveScanResult } from '@fracta/web-scan'
import { RESPONSE } from '../api-examples'
import { badgeSnippets } from '../badge'
import { MCP_TOOLS } from '../config'
import { grantConsent, syncAnalytics, type BrowserLike } from '../consent'
import { removalMailto } from '../contact'
import { gradedFleet } from '../fleet'
import { isTrackedPath } from '../ga4'
import { parseInline } from '../inline-md'
import { SAMPLE_GRADE, SAMPLE_ROWS } from '../sample-report'
import { hasIgnoredPart } from '../url-hint'

const root = join(__dirname, '../../../../..')

describe('textos do site batem com o código', () => {
  it('/mcp lista exatamente as ferramentas do servidor MCP', () => {
    const src = readFileSync(join(root, 'packages/mcp-server/src/index.ts'), 'utf8')
    const names = [...src.matchAll(/^ {6}name: '([a-z_]+)'/gm)].map((m) => m[1])
    expect(names).toContain('verify_csp')
    expect(MCP_TOOLS.map((t) => t.name).sort()).toEqual(names.sort())
  })

  it('a nota da amostra é a do grader para as falhas mostradas', () => {
    const failed = SAMPLE_ROWS.filter((r) => r.state === 'fail')
    expect(failed.every((r) => r.severity)).toBe(true)
    expect(grade(failed.map((r) => ({ severity: r.severity }) as Finding))).toEqual(SAMPLE_GRADE)
  })

  it('o exemplo da API usa a versão atual das regras', () => {
    expect(RESPONSE).toContain(`"engine": "${ENGINE_VERSION}"`)
  })

  it('o <title> de todo artigo cabe em 65 caracteres, já com o sufixo do site', () => {
    const dir = join(root, 'apps/web/content/blog')
    for (const f of readdirSync(dir)) {
      const { title, seoTitle } = matter(readFileSync(join(dir, f), 'utf8')).data
      expect(`${seoTitle ?? title} · Fracta`.length, f).toBeLessThanOrEqual(65)
    }
  })

  it('a borda do campo tem contraste de 3:1 ou mais com os dois fundos', () => {
    const css = readFileSync(join(root, 'apps/web/src/app/globals.css'), 'utf8')
    const lum = (name: string) => {
      const hex = new RegExp(`--${name}: #([0-9a-f]{6})`).exec(css)![1]
      const [r, g, b] = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
      return 0.2126 * r + 0.7152 * g + 0.0722 * b
    }
    for (const bg of ['bg', 'surface']) expect((lum('field-border') + 0.05) / (lum(bg) + 0.05)).toBeGreaterThanOrEqual(3)
  })
})

describe('prova da frota', () => {
  it('só entra site com nota; sem store, a lista é vazia', () => {
    const store = {
      getLatestConclusive: (url: string) =>
        url === 'https://verijus.com.br/' ? { shareId: 'abc', result: { grade: 'A' } as PassiveScanResult } : null,
    }
    expect(gradedFleet(store)).toEqual([{ name: 'VeriJus', domain: 'verijus.com.br', grade: 'A', href: '/r/abc' }])
    expect(gradedFleet(null)).toEqual([])
  })
})

describe('relatório', () => {
  it('lê código e negrito como texto, sem gerar HTML', () => {
    expect(parseInline('O valor `a**b` é **não `x` removível**.')).toEqual([
      { type: 'text', text: 'O valor ' },
      { type: 'code', text: 'a**b' },
      { type: 'text', text: ' é ' },
      { type: 'bold', children: [{ type: 'text', text: 'não ' }, { type: 'code', text: 'x' }, { type: 'text', text: ' removível' }] },
      { type: 'text', text: '.' },
    ])
    expect(parseInline('<img src=x onerror=1> ` ** solto')).toEqual([{ type: 'text', text: '<img src=x onerror=1> ` ** solto' }])
  })

  it('badge em Markdown leva ao relatório', () => {
    expect(badgeSnippets('abc', 'B').markdown).toMatch(/^\[!\[[^\]]+\]\(https:\/\/fracta\.pro\/api\/badge\/abc\)\]\(https:\/\/fracta\.pro\/r\/abc\)$/)
  })

  it('pedido de remoção leva o id no assunto', () => {
    expect(new URL(removalMailto('abc-1')).searchParams.get('subject')).toBe('Remoção do relatório abc-1')
  })
})

describe('formulário', () => {
  it('avisa só quando há query ou fragmento', () => {
    for (const u of ['https://a.com/?t=1', 'a.com#x']) expect(hasIgnoredPart(u), u).toBe(true)
    for (const u of ['', 'https://a.com/p', 'a.com']) expect(hasIgnoredPart(u), u).toBe(false)
  })
})

describe('cookies fora das rotas medidas', () => {
  it('aceitar no 404 grava a escolha, mas o GA4 só carrega ao chegar numa rota medida', () => {
    const scripts: unknown[] = []
    const data = new Map<string, string>()
    const w: BrowserLike = {
      localStorage: { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v) },
      location: { hostname: 'fracta.pro', origin: 'https://fracta.pro' },
      document: {
        cookie: '', title: 'x', querySelector: () => null,
        createElement: () => ({ src: '', async: false, id: '' }), head: { appendChild: (s) => scripts.push(s) },
      },
    }
    expect(isTrackedPath('/naoexiste')).toBe(false)
    expect(grantConsent(w, '/naoexiste')).toBe(false)
    expect(scripts).toHaveLength(0)
    expect(syncAnalytics(w, '/docs/api')).toBe(true)
    expect(scripts).toHaveLength(1)
  })
})
