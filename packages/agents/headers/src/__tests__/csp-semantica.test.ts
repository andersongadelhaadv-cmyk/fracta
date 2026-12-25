import { describe, it, expect } from 'vitest'
import { analyzeCsp } from '../csp.js'

const FIM = "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
const rules = (p: string) => analyzeCsp(p).map(i => i.rule)

describe('analyzeCsp — semântica do navegador', () => {
  it('vírgula separa políticas: basta uma bloquear', () => {
    expect(rules(`default-src 'self' 'unsafe-inline'; style-src 'self'; ${FIM}, script-src 'self'`)).toEqual([])
    expect(rules(`default-src 'self'; script-src 'unsafe-inline'; ${FIM}, script-src 'unsafe-inline' 'self'`)).toEqual(['csp-unsafe-inline-script'])
    // a segunda política não restringe script: não salva a primeira
    expect(rules(`default-src 'self'; script-src 'unsafe-inline'; ${FIM}, img-src 'self'`)).toEqual(['csp-unsafe-inline-script'])
  })
  it('a primeira diretiva repetida vence', () => {
    expect(rules(`default-src 'self'; script-src 'self'; script-src 'unsafe-inline' *; ${FIM}`)).toEqual([])
    expect(rules(`default-src 'self'; script-src *; script-src 'self'; ${FIM}`)).toEqual(['csp-broad-script-src'])
  })
  it('considera script-src-elem e script-src-attr', () => {
    expect(rules(`default-src 'self'; script-src-elem 'unsafe-inline'; ${FIM}`)).toEqual(['csp-unsafe-inline-script'])
    expect(rules(`default-src 'self'; script-src-attr 'unsafe-inline'; ${FIM}`)).toEqual(['csp-unsafe-inline-script'])
    expect(rules(`default-src 'self'; script-src-elem https:; ${FIM}`)).toEqual(['csp-broad-script-src'])
    expect(rules(`default-src 'self'; script-src *; script-src-elem 'self'; ${FIM}`)).toEqual([])
  })
  it('strict-dynamic com nonce/hash ignora hosts e esquemas', () => {
    expect(rules(`default-src 'self'; script-src 'strict-dynamic' 'nonce-a' https: 'unsafe-inline'; ${FIM}`)).toEqual([])
    expect(rules(`default-src 'self'; script-src 'nonce-a' https:; ${FIM}`)).toEqual(['csp-broad-script-src'])
  })
  it.each(['data:', 'https://*', '*:443', 'http://*:*'])('%s em script-src é amplo', (v) => {
    expect(rules(`default-src 'self'; script-src 'self' ${v}; ${FIM}`)).toEqual(['csp-broad-script-src'])
  })
  it('curinga de subdomínio não é amplo', () => {
    expect(rules(`default-src 'self'; script-src https://*.exemplo.com; ${FIM}`)).toEqual([])
  })
  it("object-src herda default-src 'none'", () => {
    expect(rules("default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")).toEqual([])
  })
  it('frame-ancestors, form-action e base-uri com * são fracos', () => {
    const f = analyzeCsp("default-src 'none'; frame-ancestors *; form-action https:; base-uri *")
    expect(f.map(i => i.rule)).toEqual(['csp-no-frame-ancestors', 'csp-no-form-action', 'csp-no-base-uri'])
    expect(f[0].title).toContain('aberto a qualquer site')
  })
})
