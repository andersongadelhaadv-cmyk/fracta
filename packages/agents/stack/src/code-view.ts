/**
 * Leitura estrutural leve de JS/TS (sem AST): basta para achar o fim de uma chamada e o
 * bloco que envolve um trecho, sem se confundir com parênteses dentro de texto.
 */

function skipQuoted(src: string, start: number): number {
  const quote = src[start]
  let i = start + 1
  while (i < src.length && src[i] !== '\n') {
    if (src[i] === '\\') i += 2
    else if (src[i++] === quote) return i
  }
  return i
}

function skipTemplate(src: string, start: number): number {
  let i = start + 1
  while (i < src.length) {
    if (src[i] === '\\') { i += 2; continue }
    if (src[i] === '`') return i + 1
    if (src[i] !== '$' || src[i + 1] !== '{') { i++; continue }
    i += 2
    for (let depth = 1; i < src.length && depth > 0;) {
      const c = src[i]
      if (c === '`') i = skipTemplate(src, i)
      else if (c === '"' || c === "'") i = skipQuoted(src, i)
      else { if (c === '{') depth++; else if (c === '}') depth--; i++ }
    }
  }
  return i
}

/** Fim do literal de regex, ou -1 quando a barra é divisão/JSX. */
function skipRegex(src: string, start: number): number {
  if (!/(?:^|[(,=:[!&|?{};]|=>|\breturn)\s*$/.test(src.slice(Math.max(0, start - 40), start))) return -1
  let inClass = false
  for (let i = start + 1; i < src.length && src[i] !== '\n'; i++) {
    const c = src[i]
    if (c === '\\') i++
    else if (c === '[') inClass = true
    else if (c === ']') inClass = false
    else if (c === '/' && !inClass) return i + 1
  }
  return -1
}

/** Mesmo texto e mesmos índices, com strings, comentários e regex trocados por espaço. */
export function maskCode(src: string): string {
  let out = ''
  let i = 0
  while (i < src.length) {
    const c = src[i]
    let end = -1
    if (c === '"' || c === "'") end = skipQuoted(src, i)
    else if (c === '`') end = skipTemplate(src, i)
    else if (c === '/' && src[i + 1] === '/') end = src.indexOf('\n', i) < 0 ? src.length : src.indexOf('\n', i)
    else if (c === '/' && src[i + 1] === '*') end = src.indexOf('*/', i) < 0 ? src.length : src.indexOf('*/', i) + 2
    else if (c === '/') end = skipRegex(src, i)
    if (end < 0) { out += c; i++; continue }
    end = Math.min(end, src.length)
    out += src.slice(i, end).replace(/[^\n]/g, ' ')
    i = end
  }
  return out
}

/** Índice do fechamento do bloco aberto em `open`, ou -1. */
export function closingIndex(masked: string, open: number): number {
  let depth = 1
  for (let i = open + 1; i < masked.length; i++) {
    if ('([{'.includes(masked[i])) depth++
    else if (')]}'.includes(masked[i]) && --depth === 0) return i
  }
  return -1
}

/** Índice da abertura do bloco que envolve `index`, ou -1. */
function enclosingOpen(masked: string, index: number): number {
  let depth = 0
  for (let i = index - 1; i >= 0; i--) {
    if (')]}'.includes(masked[i])) depth++
    else if ('([{'.includes(masked[i]) && depth-- === 0) return i
  }
  return -1
}

/** Primeiro argumento da chamada aberta em `open` (texto cru), ou null se ela não fecha. */
export function firstArgument(src: string, masked: string, open: number): string | null {
  const close = closingIndex(masked, open)
  if (close < 0) return null
  let depth = 0
  for (let i = open + 1; i < close; i++) {
    if ('([{'.includes(masked[i])) depth++
    else if (')]}'.includes(masked[i])) depth--
    else if (masked[i] === ',' && depth === 0) return src.slice(open + 1, i).trim()
  }
  return src.slice(open + 1, close).trim()
}

/** Um único literal de texto, sem interpolação nem concatenação. */
export function isPlainStringLiteral(expr: string): boolean {
  return /^(?:'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|`(?:\\[\s\S]|\$(?!\{)|[^`\\$])*`)$/.test(expr)
}

const QUERY_KEY = /^(?:select|include|omit|where|data|orderBy|_count|distinct)$/
const CORS_SIBLING = /\b(?:credentials|allowedHeaders|exposedHeaders|optionsSuccessStatus|preflightContinue|methods|maxAge)\s*:/

/**
 * `origin: '*'` ou `origin: true` em `index` pode ser configuração de CORS? As opções podem ser
 * montadas longe do `cors()`, então na dúvida acusa: só escapa o que é claramente uma consulta
 * (`select: { origin: true }`) ou, no caso de `true`, um arquivo que nem fala de CORS.
 */
export function isInsideCorsConfig(relPath: string, src: string, masked: string, index: number): boolean {
  // Dentro de string/template não há estrutura para subir: decide pela vizinhança.
  if (masked[index] !== src[index]) return /cors/i.test(src.slice(Math.max(0, index - 300), index))

  let child = index
  for (let open = enclosingOpen(masked, child); open >= 0; child = open, open = enclosingOpen(masked, child)) {
    const before = src.slice(Math.max(0, open - 200), open).trimEnd()
    const key = masked[open] === '{' ? before.match(/([\w$]+)['"]?\s*:$/)?.[1] : undefined
    if (key && QUERY_KEY.test(key)) return false

    // O que introduz o bloco na própria linha: `cors: {`, `const corsOptions = {`, `enableCors(`.
    const header = before.slice(before.lastIndexOf('\n') + 1).replace(/\([^()]*\)/g, '()').split(/[;{},]/).pop() ?? ''
    if (/cors/i.test(header)) return true
    // `register(cors, { ... })`, inclusive com `require('@fastify/cors')`.
    if (masked[open] === '(' && !/[{;]/.test(masked.slice(open + 1, child)) && /cors/i.test(src.slice(open + 1, child))) return true

    if (child === index && masked[open] === '{') {
      const close = closingIndex(masked, open)
      if (close > 0) {
        if (CORS_SIBLING.test(masked.slice(open, close))) return true
        const type = src.slice(close + 1, close + 60)
        if (/^\s*(?:as|satisfies)\s+\w*cors/i.test(type)) return true
        if (/^\s*(?:as|satisfies)\s+Prisma\b/.test(type)) return false
      }
      const declared = header.match(/([\w$]+)\s*(?::[^=]*)?=$/)?.[1]
      if (/:\s*Prisma\./.test(header) || (declared && /(?:select|include|where)$/i.test(declared))) return false
    }
  }
  return !/^origin\s*:\s*true/.test(src.slice(index)) || /cors/i.test(relPath) || /cors/i.test(masked)
}
