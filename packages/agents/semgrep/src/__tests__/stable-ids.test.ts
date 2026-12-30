import { expect, it } from 'vitest'
import { mapSemgrepFindings, type SemgrepRawResult } from '../index.js'

const hit = (line: number, lines = 'eval(x)'): SemgrepRawResult => ({ check_id: 'js.eval', path: 'src/a.js', start: { line }, extra: { lines } })
const ids = (...results: SemgrepRawResult[]) => mapSemgrepFindings({ saas: 's', runId: 'r', results }).map((f) => f.id)

it('o id não muda com a linha, e ocorrências iguais têm ids diferentes', () => {
  expect(ids(hit(10))).toEqual(ids(hit(42, '  eval(x) ')))
  const two = ids(hit(10), hit(20))
  expect(new Set(two).size).toBe(2)
  expect(ids(hit(10, 'eval(y)'))).not.toEqual(ids(hit(10)))
})
