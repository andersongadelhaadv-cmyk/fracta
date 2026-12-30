export type Inline = { type: 'text' | 'code'; text: string } | { type: 'bold'; children: Inline[] }

/**
 * Lê só `código` e **negrito**, o que os textos do motor usam. Devolve pedaços de TEXTO:
 * quem renderiza escapa, então nada vindo do site analisado vira HTML.
 */
export function parseInline(input: string): Inline[] {
  const out: Inline[] = []
  const re = /`([^`]+)`|\*\*(?=\S)(.+?)(?<=\S)\*\*/g
  let last = 0
  for (const m of input.matchAll(re)) {
    if (m.index > last) out.push({ type: 'text', text: input.slice(last, m.index) })
    out.push(m[1] !== undefined ? { type: 'code', text: m[1] } : { type: 'bold', children: parseInline(m[2]) })
    last = m.index + m[0].length
  }
  if (last < input.length) out.push({ type: 'text', text: input.slice(last) })
  return out
}
