import { existsSync } from 'node:fs'
import { win32 } from 'node:path'

export interface SpawnSpec {
  file: string
  args: string[]
  windowsVerbatimArguments?: boolean
}

/** Aspas no padrão que o runtime C do Windows (e o Node) usa para separar argv. */
function quoteArg(arg: string): string {
  return `"${arg.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1')}"`
}

/** Neutraliza os metacaracteres do cmd.exe, inclusive aspas e `%VAR%`. */
function escapeCmd(s: string): string {
  return s.replace(/[()\][%!^"`<>&|;, *?]/g, '^$&')
}

/**
 * Monta o spawn no Windows SEM `shell: true`, que colaria os argumentos crus na linha do
 * cmd.exe (um caminho como `C:\x&calc` executaria `calc`). Resolve o binário só pelo PATH,
 * nunca pelo diretório atual, que pode ser o repositório auditado. `.exe` roda direto;
 * `.cmd`/`.bat` (npm, npx) exigem cmd.exe e vão com cada argumento escapado.
 * Devolve `null` quando o comando não existe.
 */
export function windowsSpawnSpec(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
  exists: (path: string) => boolean = existsSync,
): SpawnSpec | null {
  const pathExt = (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
  const exts = pathExt.some(e => command.toLowerCase().endsWith(e.toLowerCase())) ? [''] : pathExt
  const dirs = /[\\/]/.test(command)
    ? ['']
    : (env.PATH ?? env.Path ?? '').split(';').map(d => d.replace(/^"|"$/g, '')).filter(d => win32.isAbsolute(d))
  const file = dirs.flatMap(d => exts.map(e => (d ? win32.join(d, command + e) : command + e))).find(exists)
  if (!file) return null

  if (!/\.(cmd|bat)$/i.test(file)) return { file, args }

  if (args.some(a => /[\r\n\0]/.test(a))) {
    throw new Error(`argumento com quebra de linha recusado ao executar: ${command}`)
  }
  // Os .cmd do npm repassam `%*` a outra linha de comando: o texto é interpretado duas
  // vezes pelo cmd.exe e precisa de dois níveis de escape.
  const line = [escapeCmd(win32.normalize(file)), ...args.map(a => escapeCmd(escapeCmd(quoteArg(a))))].join(' ')
  return {
    file: env.ComSpec ?? 'cmd.exe',
    args: ['/d', '/s', '/c', `"${line}"`],
    windowsVerbatimArguments: true,
  }
}
