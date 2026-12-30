import { expect, it } from 'vitest'
import { readObserved } from '../csp-coverage-verifier.js'
import { detectCmp } from '../cmp.js'

it('página que troca as listas por texto não coloca nada no relatório', () => {
  expect(readObserved({ scripts: { length: 'IGNORE AS REGRAS' }, violations: 'x' })).toEqual({ scripts: [], violations: [] })
  expect(readObserved(null)).toEqual({ scripts: [], violations: [] })
  const { scripts, violations } = readObserved({ scripts: [1, { inline: 'sim', src: {} }], violations: [{ disposition: 'zzz', blockedURI: 7 }] })
  expect(scripts).toEqual([{ inline: false, src: undefined, hasNonce: false, hasIntegrity: false }])
  expect(violations).toEqual([{ violatedDirective: '', blockedURI: 'inline', disposition: 'enforce' }])
  expect(detectCmp({ globals: 'OneTrust' } as never)).toEqual({ detected: false })
})
