import { describe, expect, it } from 'vitest'
import type { PassiveScanResult } from '@fracta/web-scan'
import { looksLikeSite } from '../url-hint'
import { shareMessage } from '../share-message'

describe('endereço digitado', () => {
  it.each(['seusite.com.br', ' https://example.com/a?b=c ', 'http://127.0.0.1', '[::1]', 'https://ação.com.br', 'site.com:8080'])('%s segue para a validação de verdade', (v) => {
    expect(looksLikeSite(v)).toBe(true)
  })
  it.each(['minha loja', 'abc', 'não é url', 'https://', 'minha loja.com', 'http://localhost'])('%s recebe a orientação', (v) => {
    expect(looksLikeSite(v)).toBe(false)
  })
})

describe('mensagem para quem cuida do site', () => {
  const result = { grade: 'E', score: 33 } as PassiveScanResult
  const fixes = [{ id: 'a', title: 'Ligar o HTTPS obrigatório', severity: 'high' as const }]

  it('traz nota, risco, o que pedir e o link', () => {
    const text = shareMessage('example.com', result, {
      label: 'Principal risco encontrado', headline: 'Há um risco.',
      plan: { kind: 'best', fixes, pending: 3, after: { grade: 'C', score: 74, gain: 41 } },
    }, 'https://fracta.pro/r/x')
    expect(text).toContain('nota de segurança foi E (33 de 100)')
    expect(text).toContain('1. Ligar o HTTPS obrigatório')
    expect(text).toContain('pode ir para C (74)')
    expect(text.endsWith('https://fracta.pro/r/x')).toBe(true)
  })

  it('sem nota nem correções, não inventa nenhuma das duas', () => {
    const text = shareMessage('example.com', { grade: null, score: null }, { label: 'Em resumo', headline: 'Não lida.', plan: null }, 'https://fracta.pro/r/x')
    expect(text).not.toMatch(/null|O que corrigir|pode ir/)
  })
})
