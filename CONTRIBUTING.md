# Contribuindo para o Fracta

Bem-vindo! O Fracta é um framework de auditoria de SaaS, e contribuições da comunidade são muito bem-vindas — sejam novos agents, correções de bugs, melhorias na documentação ou ideias.

Este guia descreve como rodar o projeto localmente, o padrão de commits, fluxo de branches, abertura de PRs e como criar um novo agent.

## Rodando localmente

Pré-requisitos: Node.js 22.5+ para os testes (o estado usa `node:sqlite`; a CLI publicada roda em Node 20+) e [pnpm](https://pnpm.io) 9+.

```bash
git clone https://github.com/andersongadelhaadv-cmyk/fracta.git
cd fracta
pnpm install
pnpm build
pnpm test
```

Para rodar a CLI a partir do código:

```bash
pnpm exec turbo run build --filter=fractascan
node packages/cli/dist/index.js url https://example.com
node packages/cli/dist/index.js scan --config configs/self.yaml --target fracta-self --no-state
```

## Padrão de commits

Usamos [Conventional Commits](https://www.conventionalcommits.org/). O escopo é opcional. Mensagens em pt-BR ou en, ambos aceitos.

Tipos principais:

- `feat`: nova funcionalidade
- `fix`: correção de bug
- `chore`: tarefa de manutenção (deps, lockfile, config)
- `docs`: apenas documentação
- `test`: adicionar/ajustar testes
- `refactor`: refator sem mudança de comportamento
- `ci`: pipelines, GitHub Actions, templates

Exemplos:

```
feat(agents-auth): detecta JWT sem expiração
fix(cli): corrige caminho relativo em --output
docs: adiciona exemplo de scan no README
chore: bump turbo para 2.1
```

## Branches

Nomes em kebab-case com prefixo por tipo:

- `feat/<nome-curto>` — nova feature
- `fix/<nome-curto>` — correção
- `chore/<nome-curto>` — manutenção
- `docs/<nome-curto>` — documentação

Branches saem de `master` e voltam pra `master` via PR.

## Abrindo um Pull Request

1. Faça fork (ou crie branch direto, se tiver acesso de escrita).
2. Escreva o código e os testes.
3. Rode localmente:
   ```bash
   pnpm build
   pnpm lint
   pnpm test
   ```
4. Abra o PR seguindo o template (`.github/PULL_REQUEST_TEMPLATE.md`).
5. Inclua na descrição:
   - O que muda e por quê
   - Screenshots ou output de terminal, quando relevante
   - Checklist preenchido

PRs sem descrição clara ou sem testes podem ser fechados pedindo ajustes.

## Como criar um novo agent

Cada agent vive em `packages/agents/<nome>` e implementa a interface `SecurityAgent`, exportada por `@fracta/core`. O `packages/agents/docs` é o exemplo mais simples: copie o `package.json` e o `tsconfig.json` dele.

```
packages/agents/<nome>/
├── package.json              # name: @fracta/agent-<nome>
├── tsconfig.json
└── src/
    ├── index.ts              # exporta a classe do agent
    └── __tests__/<nome>.test.ts
```

Esqueleto (`src/index.ts`):

```ts
import { SkippedCheck, stableFindingId, type AgentCategory, type Finding, type ScanScope, type SecurityAgent } from '@fracta/core'

export class MeuAgent implements SecurityAgent {
  name = 'MEU Agent'
  category: AgentCategory = 'security'
  concurrency = 1
  timeoutMs = 15_000

  async run(scope: ScanScope): Promise<Finding[]> {
    // Sem o que precisa para rodar, pule. Nunca devolva lista vazia: ela significa "verificado e limpo".
    if (!scope.target.repoPath) throw new SkippedCheck('sem repoPath')
    return []
  }
}
```

Teste mínimo (`src/__tests__/meu.test.ts`):

```ts
import { expect, it } from 'vitest'
import { MeuAgent } from '../index.js'

it('sem repositório, pula em vez de dizer que está limpo', async () => {
  const scope = { target: { name: 'x', url: '', stack: [] }, depth: 'full' as const, agents: [], runId: 'r', startedAt: new Date() }
  await expect(new MeuAgent().run(scope)).rejects.toThrow('sem repoPath')
})
```

Regras dos achados:

- `id` vem de `stableFindingId` e não depende do número da linha (`createSnippetKeyer`), para a supressão continuar valendo.
- Nunca inclua o valor de um segredo no achado.
- O repositório e o site auditados são hostis: não execute nada deles.

Registre o agent em `packages/cli/src/index.ts` e, se fizer sentido no editor, em `packages/mcp-server/src/index.ts`.

## Revisão e merge

- Merge só por PR, com a CI verde e *squash & merge*. Push direto em `master` não é permitido.
- Mudança de código passa por uma revisão independente de quem escreveu. O corpo do PR registra o resultado.

## Dúvidas?

Abra uma issue com a label `question` ou contate o mantenedor em [contato@previusia.com.br](mailto:contato@previusia.com.br).
