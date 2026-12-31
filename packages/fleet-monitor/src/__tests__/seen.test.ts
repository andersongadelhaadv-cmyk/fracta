import { describe, expect, it } from 'vitest'
import { markOf, newSince } from '../seen.js'
import type { Regression } from '../monitor.js'

const piora = (domain: string, after = 'B'): Regression => ({ label: domain, domain, kind: 'grade-drop', before: 'A', after }) as Regression

describe('aviso de piora da frota', () => {
  it('avisa uma vez, e de novo se piorar mais', () => {
    const first = newSince([piora('um.test')], [])
    expect(first.fresh).toHaveLength(1)
    expect(newSince([piora('um.test')], first.seen).fresh).toEqual([])
    expect(newSince([piora('um.test', 'C')], first.seen).fresh).toHaveLength(1)
  })

  it('site que melhorou e voltou a piorar avisa de novo', () => {
    const first = newSince([piora('um.test')], [])
    const good = newSince([], first.seen)
    expect(good.seen).toEqual([])
    expect(newSince([piora('um.test')], good.seen).fresh).toHaveLength(1)
  })

  it('a marca não traz o site nem a nota', () => {
    expect(markOf(piora('um.test'))).toMatch(/^[0-9a-f]{16}$/)
  })
})
