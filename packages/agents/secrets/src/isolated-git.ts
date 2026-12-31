import { dirname, join, resolve } from 'node:path'
import { cp, lstat, mkdir, readFile, readdir, realpath, stat, writeFile } from 'node:fs/promises'
import { SkippedCheck } from '@fracta/core'

export interface IsolatedGit {
  /** Clone raso: o histórico anterior ao corte não existe na máquina. */
  shallow: boolean
  /** Clone parcial: pode faltar conteúdo, que só o git do repositório saberia baixar. */
  partialClone: boolean
}

/** Variáveis que fariam o git ignorar a pasta isolada (ex.: Fracta chamado de um hook). */
export const GIT_ENV_RESET: NodeJS.ProcessEnv = Object.fromEntries([
  'GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_NAMESPACE', 'GIT_SHALLOW_FILE',
  'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_ATTR_SOURCE', 'GIT_EXTERNAL_DIFF',
].map(name => [name, undefined]))

const isDir = (path: string): Promise<boolean> => stat(path).then(s => s.isDirectory(), () => false)
const isFile = (path: string): Promise<boolean> => stat(path).then(s => s.isFile(), () => false)
/** Só arquivo comum: ler um FIFO plantado no `.git` penduraria o processo. */
const readText = async (path: string): Promise<string | null> => await isFile(path) ? readFile(path, 'utf8').catch(() => null) : null

/** Acha o diretório git como o próprio git faria: `.git` pasta, `.git` arquivo, bare ou pasta acima. */
async function findGitDir(start: string): Promise<string | null> {
  for (let dir = await realpath(start); ; dir = dirname(dir)) {
    const dotGit = join(dir, '.git')
    if (await isFile(dotGit)) {
      const target = /^gitdir: (.+)/.exec(await readText(dotGit) ?? '')?.[1].trim()
      return target ? resolve(dir, target) : null
    }
    for (const candidate of [dotGit, dir]) {
      if (await isFile(join(candidate, 'HEAD')) && await isDir(join(candidate, 'objects')) && await isDir(join(candidate, 'refs'))) return candidate
    }
    if (dirname(dir) === dir) return null
  }
}

/**
 * Monta em `dest` um repositório bare que enxerga o histórico do alvo sem herdar nada que
 * execute comando. O `.git/config` do alvo é código não confiável: `textconv`, `fsmonitor`,
 * `gpg.program`, `core.sshCommand` e `include` rodam o que o autor quiser em quem audita.
 * Só entram dados (refs, HEAD, corte raso); os objetos são lidos no lugar, por `alternates`,
 * então repositório grande não é copiado. Nenhum comando git roda dentro do alvo.
 */
export async function isolateGit(repoPath: string, dest: string): Promise<IsolatedGit> {
  const gitDir = await findGitDir(repoPath)
  if (!gitDir) throw new SkippedCheck('a pasta não é um repositório git — não há histórico para escanear', true)

  // Worktree: refs, objetos e config ficam no repositório principal; o HEAD é da worktree.
  const commonRel = (await readText(join(gitDir, 'commondir')))?.trim()
  const common = commonRel ? resolve(gitDir, commonRel) : gitDir
  const config = await readText(join(common, 'config')) ?? ''

  const refStorage = /\brefstorage\s*=\s*"?(\w+)/i.exec(config)?.[1]
  if (refStorage && refStorage.toLowerCase() !== 'files') {
    throw new SkippedCheck(`o repositório guarda refs no formato ${refStorage}, que o Fracta ainda não lê — histórico NÃO escaneado`, true)
  }
  const sha256 = /\bobjectformat\s*=\s*"?sha256/i.test(config)

  const objects = (await realpath(join(common, 'objects'))).replace(/\\/g, '/')
  if (/[\r\n]/.test(objects)) throw new SkippedCheck('o caminho do repositório tem quebra de linha — histórico NÃO escaneado', true)

  await mkdir(join(dest, 'objects', 'info'), { recursive: true })
  await mkdir(join(dest, 'info'), { recursive: true })
  await writeFile(join(dest, 'objects', 'info', 'alternates'), `${objects}\n`)
  // commit-graph e refs/replace do alvo podem mentir sobre o histórico e esconder commits.
  await writeFile(join(dest, 'config'), [
    '[core]', `\trepositoryformatversion = ${sha256 ? 1 : 0}`, '\tbare = true', '\tcommitGraph = false', '\tuseReplaceRefs = false',
    '[log]', '\tshowSignature = false',
    ...(sha256 ? ['[extensions]', '\tobjectformat = sha256'] : []), '',
  ].join('\n'))
  // Vence o .gitattributes versionado: `-diff`/`binary` esconderia o arquivo do `git log -p`.
  await writeFile(join(dest, 'info', 'attributes'), '* !diff\n')

  await writeFile(join(dest, 'HEAD'), await readFile(join(gitDir, 'HEAD')))
  // Link em refs/ faria o git percorrer o disco. Pular em silêncio esconderia commits: o
  // histórico não lido vira ressalva, nunca "limpo".
  await cp(join(common, 'refs'), join(dest, 'refs'), {
    recursive: true,
    filter: async (src) => {
      const s = await lstat(src)
      if (s.isFile() || s.isDirectory()) return true
      throw new SkippedCheck('o repositório guarda refs por link simbólico — histórico NÃO escaneado', true)
    },
  })
  for (const file of ['packed-refs', 'shallow']) {
    if (await isFile(join(common, file))) await writeFile(join(dest, file), await readFile(join(common, file)))
  }

  // `git log --all` também percorre o HEAD solto das outras worktrees; aqui eles viram refs.
  const worktrees = await readdir(join(common, 'worktrees')).catch(() => [] as string[])
  const heads = [join(common, 'HEAD'), ...worktrees.map(w => join(common, 'worktrees', w, 'HEAD'))]
  await mkdir(join(dest, 'refs', 'fracta'), { recursive: true })
  for (const [i, head] of heads.entries()) {
    const hash = (await readText(head))?.trim()
    if (hash && /^[0-9a-f]{40,64}$/.test(hash)) await writeFile(join(dest, 'refs', 'fracta', `head-${i}`), `${hash}\n`)
  }

  return {
    shallow: await isFile(join(dest, 'shallow')),
    partialClone: /\bpartialclone\b|\bpromisor\s*=/i.test(config),
  }
}
