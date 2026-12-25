import { describe, it, expect } from 'vitest'
import { windowsSpawnSpec } from '../win-spawn.js'

const env = { PATH: 'C:\\Program Files\\nodejs;.;C:\\bin', PATHEXT: '.COM;.EXE;.BAT;.CMD', ComSpec: 'C:\\Windows\\System32\\cmd.exe' }
const NPM = 'C:\\Program Files\\nodejs\\npm.CMD'
const files = new Set([NPM, 'C:\\bin\\gitleaks.EXE'])
const exists = (p: string) => files.has(p)

/** Simula UMA passada do cmd.exe: `^` protege o próximo caractere; metacaractere solto = injeção. */
function cmdPass(line: string): string {
  let out = ''
  let quoted = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (!quoted && c === '^') { out += line[++i]; continue }
    if (c === '"') quoted = !quoted
    else if (!quoted && /[&|<>%]/.test(c)) throw new Error(`metacaractere ativo: ${c}`)
    out += c
  }
  return out
}

describe('windowsSpawnSpec', () => {
  it('.exe roda direto, com o caminho do usuário intacto e sem cmd.exe', () => {
    const spec = windowsSpawnSpec('gitleaks', ['--source', 'C:\\x&calc'], env, exists)
    expect(spec).toEqual({ file: 'C:\\bin\\gitleaks.EXE', args: ['--source', 'C:\\x&calc'] })
  })

  it('npm.cmd continua funcionando, via cmd.exe', () => {
    const spec = windowsSpawnSpec('npm', ['audit', '--json'], env, exists)!
    expect(spec.file).toBe(env.ComSpec)
    expect(spec.args.slice(0, 3)).toEqual(['/d', '/s', '/c'])
    expect(spec.windowsVerbatimArguments).toBe(true)
    const line = spec.args[3].slice(1, -1) // /s remove só o par externo de aspas
    expect(cmdPass(line)).toContain(NPM)
  })

  it.each(['C:\\x&calc', 'a"&calc&"', '%PATH%', 'a|b>c', '^&calc'])('neutraliza %s nas duas passadas do .cmd', (evil) => {
    const spec = windowsSpawnSpec('npm', [evil], env, exists)!
    const line = spec.args[3].slice(1, -1)
    const arg = line.slice(line.indexOf('npm.CMD ') + 'npm.CMD '.length)
    expect(cmdPass(cmdPass(arg))).toBe(`"${evil.replace(/"/g, '\\"')}"`)
  })

  it('recusa quebra de linha em argumento de .cmd', () => {
    expect(() => windowsSpawnSpec('npm', ['a\r\ncalc'], env, exists)).toThrow(/quebra de linha/)
  })

  it('não procura no diretório atual e devolve null quando o binário não existe', () => {
    const seen: string[] = []
    expect(windowsSpawnSpec('semgrep', [], env, p => { seen.push(p); return false })).toBeNull()
    expect(seen.length).toBeGreaterThan(0)
    expect(seen.every(p => p.startsWith('C:\\'))).toBe(true)
  })
})
