import { describe, it, expect } from 'vitest'
import { redactSensitive, describeBody, loginFailureReason, createFallbackDetector } from '../redact.js'
import type { HttpResponse } from '../types.js'

describe('redactSensitive', () => {
  const casos: Array<[string, string]> = [
    ['cpf 111.222.333-44 ok', '111.222.333-44'],
    ['cpf 11122233344 ok', '11122233344'],
    ['cnpj 11.222.333/0001-81', '11.222.333/0001-81'],
    ['cnpj 11222333000181', '11222333000181'],
    ['cnpj novo 12.ABC.345/01DE-35', '12.ABC.345/01DE-35'],
    ['fale com fulana.silva@exemplo.com.br', 'fulana.silva@exemplo.com.br'],
    ['tel (11) 98765-4321', '98765-4321'],
    ['tel +55 11 98765-4321', '98765-4321'],
    ['tel +5511987654321', '987654321'],
    ['t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_1', 'eyJzdWIiOiIxIn0'],
    ['alg none eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.', 'eyJzdWIiOiIxIn0'],
    ['k sk-ant-api03-FICTICIOFICTICIO', 'FICTICIOFICTICIO'],
    ['Authorization: Bearer abcdef123456789', 'abcdef123456789'],
    ['{"senha":"SENHA-FICTICIA-123"}', 'SENHA-FICTICIA-123'],
    ['{\\"password\\":\\"SENHA-FICTICIA-123\\"}', 'SENHA-FICTICIA-123'],
    ['{"senha":"frase com espacos"}', 'com espacos'],
    ['DB_PASSWORD=hunter2 fim', 'hunter2'],
    ['postgres://app:hunter2@db/x', 'hunter2'],
    ['-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----', 'MIIabc'],
  ]
  it.each(casos)('mascara %s', (texto, segredo) => {
    expect(redactSensitive(texto)).not.toContain(segredo)
  })

  it('preserva texto técnico útil', () => {
    const s = 'GET /api/users/1 → HTTP 200 (107 bytes), lodash@4.17.21, 127.0.0.1:5432, max-age=31536000, linha 42'
    expect(redactSensitive(s)).toBe(s)
  })

  it('não trava com entrada hostil longa', () => {
    const t = Date.now()
    for (const s of ['eyJ', 'a.', 'senha', 'a@a.', '1 ', '://a:']) redactSensitive(s.repeat(40_000))
    expect(Date.now() - t).toBeLessThan(3_000)
  })
})

describe('describeBody', () => {
  it('traz tamanho e nomes de chaves, nunca valores', () => {
    const d = describeBody('{"nome":"Fulano","cpf":"111.222.333-44"}')
    expect(d).toBe('40 bytes, JSON, chaves: nome, cpf')
  })
  it('lista: chaves do primeiro item; chave que é dado pessoal é omitida', () => {
    expect(describeBody('[{"id":1},{"id":2}]')).toContain('2 item(ns), chaves: id')
    const d = describeBody('{"a@b.com":1,"11122233344":2}')
    expect(d).not.toMatch(/a@b|111222/)
  })
  it('corpo não-JSON é omitido', () => {
    expect(describeBody('CPF 111.222.333-44')).not.toContain('111')
  })
})

it('loginFailureReason descarta o corpo da resposta', () => {
  const r = loginFailureReason(new Error('Auth failed: /login returned HTTP 401. Body: {"nome":"Fulano"}'))
  expect(r).toContain('HTTP 401')
  expect(r).not.toContain('Fulano')
})

describe('createFallbackDetector', () => {
  const res = (raw: string, type = 'application/json', status = 200): HttpResponse =>
    ({ status, headers: { 'content-type': type }, body: raw, raw })
  const client = (fn: (p: string) => HttpResponse) => ({ request: async (p: string) => fn(p) })

  it('SPA: index.html em qualquer rota é coringa; JSON real não é', async () => {
    const html = '<!doctype html><div id=root></div>'
    const isFallback = await createFallbackDetector(client(() => res(html, 'text/html')))
    expect(isFallback('/admin', res(html, 'text/html'))).toBe(true)
    expect(isFallback('/api/users', res(html, 'text/html'))).toBe(true)
    expect(isFallback('/api/users', res('[{"cpf":"x"}]'))).toBe(false)
    expect(isFallback('/admin', res(html + 'x'.repeat(500), 'text/html'))).toBe(false)
  })
  it('PHP: JSON servido como text/html continua sendo dado, não página', async () => {
    const isFallback = await createFallbackDetector(client(() => res('<h1>Not Found</h1>', 'text/html', 404)))
    expect(isFallback('/api/users', res('[{"id":1,"nome":"Fulano"}]', 'text/html; charset=UTF-8'))).toBe(false)
  })
  it('API que responde 200 com o mesmo erro para tudo é coringa, mesmo ecoando a rota', async () => {
    const isFallback = await createFallbackDetector(client(p => res(`{"erro":"sem rota ${p}"}`)))
    expect(isFallback('/api/users', res('{"erro":"sem rota /api/users"}'))).toBe(true)
    expect(isFallback('/api/users', res('{"erro":"x","dados":[1]}'))).toBe(false)
  })
  it('servidor que devolve 404 para rota inexistente: nada é coringa', async () => {
    const isFallback = await createFallbackDetector(client(() => res('{}', 'application/json', 404)))
    expect(isFallback('/admin', res('<html>painel</html>', 'text/html'))).toBe(false)
  })
})
