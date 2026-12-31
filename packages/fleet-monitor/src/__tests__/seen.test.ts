import { describe, expect, it } from 'vitest'
import { markOf, newSince, privateStatus } from '../seen.js'
import { ratchetBaseline, type Baseline, type DomainResult, type Regression } from '../monitor.js'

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

describe('modo privado', () => {
  const site = (domain: string, grade: DomainResult['grade'], engine?: string): DomainResult => ({
    domain, label: `Rótulo ${domain}`, grade, score: grade ? 80 : null, verdict: grade ? 'ok' : 'inconclusive',
    scannedAt: '2026-12-31T00:00:00Z', engine, checks: ['x'],
  })
  const base = (...rs: DomainResult[]): Baseline => ratchetBaseline(rs, {})

  it('nota menor com régua nova avisa uma vez: a referência antiga some nesta rodada', () => {
    const before = base(site('um.test', 'A'), site('dois.test', 'A'))
    const now = [site('um.test', 'B', 'nova'), site('dois.test', 'A', 'nova')]
    expect(privateStatus(now, before, []).alert).toContain('1 site(s) com nota menor')
    expect(privateStatus(now, ratchetBaseline(now, before), []).alert).toBe('')
  })

  it('maioria sem leitura avisa sempre, mesmo já vista', () => {
    const before = base(site('um.test', 'A', 'v'), site('dois.test', 'A', 'v'))
    const now = [site('um.test', null, 'v'), site('dois.test', null, 'v')]
    const first = privateStatus(now, before, [])
    expect(privateStatus(now, before, first.seen).alert).toBe('2 de 2 sites não puderam ser lidos')
  })

  it('nada do que é público traz site, rótulo ou mudança de nota', () => {
    const now = [site('um.test', 'C', 'v'), site('dois.test', 'B', 'nova'), site('tres.test', null, 'v')]
    const { summary, alert, seen } = privateStatus(now, base(site('um.test', 'A', 'v'), site('dois.test', 'A', 'v'), site('tres.test', 'A', 'v')), [])
    expect(alert).toContain('2 site(s) com piora nova')
    expect(`${summary} ${alert} ${seen.join()}`).not.toMatch(/\.test|Rótulo|→/)
  })
})
