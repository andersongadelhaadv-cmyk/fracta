import { describe, expect, it } from 'vitest'
import { COMPANY_CNPJ } from '../contact'

const digit = (nums: number[], weights: number[]) => {
  const r = nums.reduce((sum, n, i) => sum + n * weights[i]!, 0) % 11
  return r < 2 ? 0 : 11 - r
}

describe('dados da empresa', () => {
  it('o CNPJ publicado tem formato e dígitos verificadores válidos', () => {
    expect(COMPANY_CNPJ).toMatch(/^\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}$/)
    const n = COMPANY_CNPJ.replace(/\D/g, '').split('').map(Number)
    const w = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    const first = digit(n.slice(0, 12), w)
    expect(n.slice(12)).toEqual([first, digit([...n.slice(0, 12), first], [6, ...w])])
  })
})
