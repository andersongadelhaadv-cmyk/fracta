import type { Severity } from './types.js'

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info']

/** Erro de CONFIGURAÇÃO do usuário (nome/valor desconhecido): a CLI mostra só a mensagem, sem stack. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ConfigError'
  }
}

/**
 * Normaliza severidades digitadas pelo usuário (`CRITICAL` → `critical`) e recusa as
 * desconhecidas. Sem isto, `hihg` nunca casa com achado nenhum e o scan "passa" sempre.
 */
export function parseSeverities(values: readonly string[], origem: string): Severity[] {
  return values.map(raw => {
    const s = String(raw).trim().toLowerCase()
    if (!(SEVERITIES as readonly string[]).includes(s)) {
      throw new ConfigError(`Severidade desconhecida em ${origem}: "${raw}". Valores válidos: ${SEVERITIES.join(', ')}.`)
    }
    return s as Severity
  })
}

/**
 * Resolve os nomes de `agents:` contra os agentes registrados, ignorando maiúsculas.
 * Nome desconhecido é erro: filtrar em silêncio deixaria o scan sem aquele check.
 */
export function resolveAgentNames(requested: unknown, available: readonly string[]): string[] {
  if (!Array.isArray(requested)) {
    throw new ConfigError('`agents` precisa ser uma lista de nomes (ex.: agents: ["HEADERS Agent"]).')
  }
  const byKey = new Map(available.map(n => [n.toLowerCase(), n]))
  const find = (r: unknown) => byKey.get(String(r).trim().toLowerCase())
  const desconhecidos = requested.filter(r => !find(r))
  if (desconhecidos.length > 0) {
    throw new ConfigError(
      `Agente desconhecido em \`agents\`: ${desconhecidos.map(d => `"${d}"`).join(', ')}. ` +
      `Agentes disponíveis: ${available.join(', ')}.`,
    )
  }
  return requested.map(r => find(r)!)
}
