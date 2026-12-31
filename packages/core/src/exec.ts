import { spawn } from 'node:child_process'
import { windowsSpawnSpec, type SpawnSpec } from './win-spawn.js'

export interface CommandResult {
  stdout: string
  stderr: string
  code: number | null
}

export interface RunCommandOptions {
  cwd?: string
  timeoutMs?: number
  /** Texto a enviar no stdin do processo (ex.: para ferramentas que leem stdin). */
  input?: string
  /** Somadas às do processo; `undefined` remove a variável do comando. */
  env?: NodeJS.ProcessEnv
}

export type CommandRunner = (
  command: string,
  args: string[],
  opts?: RunCommandOptions,
) => Promise<CommandResult>

/**
 * Executa um comando externo de forma read-only e captura stdout/stderr.
 * Compartilhado pelos agentes baseados em repositório (npm audit, gitleaks...).
 * Rejeita com ENOENT se o binário não existe (o agente decide skip vs error) e
 * com erro de timeout se estourar o prazo. Nunca usa a saída para escrever nada.
 */
export const runCommand: CommandRunner = (command, args, opts = {}) => {
  return new Promise<CommandResult>((resolve, reject) => {
    // Nunca `shell: true`: args podem trazer caminho do usuário (ver windowsSpawnSpec).
    const spec: SpawnSpec | null = process.platform === 'win32'
      ? windowsSpawnSpec(command, args)
      : { file: command, args }
    if (!spec) {
      reject(Object.assign(new Error(`spawn ${command} ENOENT`), { code: 'ENOENT' }))
      return
    }
    const child = spawn(spec.file, spec.args, {
      cwd: opts.cwd,
      env: { ...process.env, ...opts.env },
      windowsVerbatimArguments: spec.windowsVerbatimArguments,
    })

    let stdout = ''
    let stderr = ''
    let timer: NodeJS.Timeout | undefined

    if (opts.timeoutMs) {
      timer = setTimeout(() => {
        child.kill('SIGKILL')
        reject(new Error(`timeout após ${opts.timeoutMs}ms ao executar: ${command}`))
      }, opts.timeoutMs)
    }

    child.stdout.on('data', d => { stdout += d.toString() })
    child.stderr.on('data', d => { stderr += d.toString() })
    child.on('error', err => {
      if (timer) clearTimeout(timer)
      reject(err)
    })
    child.on('close', code => {
      if (timer) clearTimeout(timer)
      resolve({ stdout, stderr, code })
    })

    if (opts.input !== undefined) {
      child.stdin.write(opts.input)
      child.stdin.end()
    }
  })
}
