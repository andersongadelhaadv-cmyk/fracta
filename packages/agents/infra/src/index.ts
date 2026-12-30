import { readFile } from 'node:fs/promises'
import { connect } from 'node:net'
import type {
  SecurityAgent, ScanScope, Finding, AgentCategory, Severity, ProposedFix,
} from '@fracta/core'
import { SkippedCheck, createSnippetKeyer, stableFindingId } from '@fracta/core'

/**
 * Sonda UMA porta TCP num host. Retorna `true` SOMENTE quando a conexão é
 * ACEITA (evento 'connect' = porta aberta/exposta). Timeout, recusa (closed) ou
 * qualquer erro → `false` (porta fechada/inalcançável). É injetável p/ teste —
 * os testes nunca abrem socket real.
 */
export type PortProber = (host: string, port: number, timeoutMs: number) => Promise<boolean>

/** Prober padrão via node:net (espelha o padrão de health.ts). 100% read-only. */
export const defaultProbePort: PortProber = (host, port, timeoutMs) =>
  new Promise<boolean>(resolve => {
    const socket = connect({ host, port })
    let settled = false
    const finish = (open: boolean): void => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(open)
    }
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true)) // aceitou → porta EXPOSTA
    socket.once('timeout', () => finish(false))
    socket.once('error', () => finish(false)) // recusada/erro → fechada
  })

/** Portas de banco/cache/fila que NUNCA deveriam estar abertas à internet. */
const DB_PORTS: ReadonlyArray<{ port: number; nome: string }> = [
  { port: 5432, nome: 'PostgreSQL' },
  { port: 3306, nome: 'MySQL/MariaDB' },
  { port: 1433, nome: 'SQL Server' },
  { port: 27017, nome: 'MongoDB' },
  { port: 6379, nome: 'Redis' },
  { port: 11211, nome: 'Memcached' },
  { port: 9200, nome: 'Elasticsearch' },
  { port: 9300, nome: 'Elasticsearch (transporte)' },
  { port: 5672, nome: 'RabbitMQ' },
  { port: 15672, nome: 'RabbitMQ (painel)' },
]

const PORT = String.raw`\d+(?:-\d+)?|\$\{[^}]+\}|\$\w+`
const BIND_IP = String.raw`\[[\da-fA-F:.]+\]|::1|\d+(?:\.\d+){3}|localhost|\$\{[^}]+\}|\$\w+`
/** `[ip:]host:container[/proto]` da forma curta do compose. */
const PORT_MAPPING = new RegExp(
  String.raw`(?<=^|[\s"'\[,])(?:(${BIND_IP}):)?(${PORT}):(${PORT})(?:/(?:tcp|udp))?(?=["'\s,\]]|$)`, 'g')
/** Endereço que só o próprio servidor alcança, inclusive como padrão de `${BIND:-127.0.0.1}`. */
const LOOPBACK = /^(?:\$\{\w+:?-)?(?:127(?:\.\d+){3}|\[?::1\]?|localhost)\}?$/

/** A porta cabe em `5432`, `5430-5435` ou no padrão de `${DB_PORT:-5432}`? */
function coversPort(spec: string, port: number): boolean {
  const m = spec.match(/^(?:\$\{\w+:?-)?(\d+)(?:-(\d+))?\}?$/)
  return m !== null && port >= Number(m[1]) && port <= Number(m[2] ?? m[1])
}

const UFW_DOCKER =
  'Atenção: `ufw deny` NÃO bloqueia porta publicada pelo Docker, porque o Docker cria as próprias regras de ' +
  'iptables e o tráfego do container não passa pelas do ufw.'

const PROBE_TIMEOUT_MS = 4_000

/**
 * Agente de infra — postura de VPS/Docker/SSH. 100% READ-ONLY: apenas LÊ arquivos
 * e tenta CONECTAR em portas TCP. NUNCA roda ufw, edita sshd_config, reinicia
 * serviços ou executa qualquer comando mutador (regra do incidente de prod: uma
 * mudança de infra mal-aplicada derruba a frota — por isso infra aqui só observa).
 *
 * Cada sub-check é independente: se faltar o input específico dele, ele é apenas
 * ignorado (não gera nada). O agente só lança `SkippedCheck` quando NÃO há nenhum
 * dado de infra (host/sshConfigPath/dockerComposePath ausentes).
 *
 * Todo `proposedFix` é PROPOSTA (comando/diff para revisão), jamais aplicada;
 * `riskOfApplying` é sempre preenchido com honestidade.
 */
export class InfraAgent implements SecurityAgent {
  name = 'INFRA Agent'
  category: AgentCategory = 'infra'
  concurrency = 1
  timeoutMs = 30_000

  constructor(private readonly probePort: PortProber = defaultProbePort) {}

  async run(scope: ScanScope): Promise<Finding[]> {
    const infra = scope.target.infra
    if (!infra || (!infra.host && !infra.sshConfigPath && !infra.dockerComposePath)) {
      throw new SkippedCheck(
        'sem dados de infra (host/sshConfigPath/dockerComposePath) — InfraAgent não tem o que observar',
      )
    }

    const findings: Finding[] = []
    const unread: string[] = []

    if (infra.host) {
      findings.push(...await this.checkExposedDbPorts(scope, infra.host))
    }
    if (infra.sshConfigPath) {
      findings.push(...await this.checkSshConfig(scope, infra.sshConfigPath, unread))
    }
    if (infra.dockerComposePath) {
      findings.push(...await this.checkDockerCompose(scope, infra.dockerComposePath, unread))
    }

    if (unread.length > 0) {
      const motivo = `arquivo(s) configurado(s) não encontrado(s) ou ilegível(is): ${unread.join(', ')}`
      // Sem achado relevante, "ok" passaria por infra verificada: vira skip degradado.
      if (findings.every(f => f.severity === 'low')) {
        const others = findings.map(f => f.title).join('; ')
        throw new SkippedCheck(motivo + (others ? `. Outros achados: ${others}` : ''), true)
      }
      findings.push({
        id: stableFindingId({ saas: scope.target.name, camada: this.category, rule: 'infra-config-unread' }),
        runId: scope.runId,
        agent: this.name,
        category: this.category,
        camada: this.category,
        severity: 'info',
        title: 'Infra verificada só em parte: arquivo configurado não foi lido',
        description: `${motivo}. Ausência de achado sobre ele não significa que está seguro.`,
        recommendation: 'Corrija o caminho em `infra` no targets.yaml e rode de novo.',
        createdAt: new Date(),
      })
    }

    return findings
  }

  // 1) Portas de banco expostas — o achado de infra mais perigoso. -----------
  private async checkExposedDbPorts(scope: ScanScope, host: string): Promise<Finding[]> {
    const findings: Finding[] = []
    // Em paralelo: em série, só os timeouts já passariam do limite do agente.
    const open = await Promise.all(DB_PORTS.map(({ port }) => this.probePort(host, port, PROBE_TIMEOUT_MS)))
    for (const { port, nome } of DB_PORTS.filter((_, i) => open[i])) {
      const location = `${host}:${port}`
      findings.push(this.finding(scope, {
        rule: `db-port-exposed:${port}`,
        location,
        severity: 'critical',
        title: `Porta de banco/cache/fila exposta à internet: ${nome} (${port})`,
        description:
          `A porta ${port} (${nome}) ACEITOU conexão TCP a partir do exterior em ${location}. ` +
          `Um banco, cache ou fila alcançável pela internet é o vetor de comprometimento mais grave: ` +
          `permite ataques de força bruta, exploração direta e exfiltração de dados.`,
        evidence: `TCP connect aceito em ${location} (porta aberta externamente)`,
        recommendation:
          `Faça o serviço escutar apenas em localhost (127.0.0.1). Se ele roda em Docker, publique como ` +
          `\`"127.0.0.1:${port}:${port}"\` ou não publique a porta. ${UFW_DOCKER}`,
        proposedFix: {
          description:
            `Serviço em Docker: troque o mapeamento por \`"127.0.0.1:${port}:${port}"\` e recrie o container. ` +
            `Serviço instalado direto no servidor: configure o ${nome} para bind 127.0.0.1 e, como segunda ` +
            `camada, \`sudo ufw deny ${port}/tcp\`.`,
          riskOfApplying:
            `PROPOSTA — revise antes. Fechar uma porta EM USO pode cortar a conectividade da aplicação ` +
            `se ela se conecta ao ${nome} por esta interface pública. Garanta que a app usa rede interna/localhost ` +
            `antes de fechar, ou você derruba o serviço.`,
        },
      }))
    }
    return findings
  }

  // 2) sshd_config — leitura do arquivo (se fornecido e legível). ------------
  private async checkSshConfig(scope: ScanScope, path: string, unread: string[]): Promise<Finding[]> {
    const text = await this.readTextOrSkipSubcheck(path)
    if (text === null) { unread.push(path); return [] }

    const findings: Finding[] = []

    if (!this.sshDirectiveSet(text, 'PasswordAuthentication', 'no')) {
      findings.push(this.finding(scope, {
        rule: 'ssh-password-auth',
        location: path,
        severity: 'high',
        title: 'SSH permite autenticação por senha',
        description:
          `O sshd_config (${path}) não define \`PasswordAuthentication no\`. Login por senha expõe o servidor ` +
          `a força bruta e credential stuffing; chaves SSH são o padrão recomendado.`,
        evidence: `sshd_config sem \`PasswordAuthentication no\``,
        recommendation: 'Desative a autenticação por senha e use apenas chaves SSH.',
        proposedFix: {
          description:
            'Em sshd_config defina:\n  PasswordAuthentication no\n  ' +
            'ChallengeResponseAuthentication no\nDepois: `sudo systemctl reload sshd`.',
          command: 'sudo systemctl reload sshd',
          riskOfApplying:
            'PROPOSTA — revise antes. Desativar senha SEM ter uma chave SSH funcionando TRANCA você para fora ' +
            'do servidor. Confirme login por chave numa sessão paralela antes de aplicar e recarregar o sshd.',
        },
      }))
    }

    if (!this.sshDirectiveSet(text, 'PermitRootLogin', 'no')) {
      findings.push(this.finding(scope, {
        rule: 'ssh-root-login',
        location: path,
        severity: 'high',
        title: 'SSH permite login direto como root',
        description:
          `O sshd_config (${path}) não define \`PermitRootLogin no\`. Login direto de root remove a barreira ` +
          `de auditoria/sudo e torna o alvo de força bruta o usuário mais privilegiado.`,
        evidence: `sshd_config sem \`PermitRootLogin no\``,
        recommendation: 'Proíba login direto de root; acesse via usuário comum + sudo.',
        proposedFix: {
          description:
            'Em sshd_config defina:\n  PermitRootLogin no\nDepois: `sudo systemctl reload sshd`.',
          command: 'sudo systemctl reload sshd',
          riskOfApplying:
            'PROPOSTA — revise antes. Se o único acesso for via root, proibir root login te tranca para fora. ' +
            'Garanta um usuário não-root com sudo e chave SSH funcionando antes de aplicar.',
        },
      }))
    }

    return findings
  }

  // 3) docker-compose — heurística por linha, SEM dependência de yaml. -------
  private async checkDockerCompose(scope: ScanScope, path: string, unread: string[]): Promise<Finding[]> {
    const text = await this.readTextOrSkipSubcheck(path)
    if (text === null) { unread.push(path); return [] }

    const findings: Finding[] = []
    const lines = text.split(/\r?\n/)

    // 3a) Portas de banco/cache/fila publicadas para fora do servidor via `ports:`.
    const keyFor = createSnippetKeyer()
    lines.forEach((line, i) => {
      for (const { port, nome, mapping } of this.publishedDbPorts(line)) {
        findings.push(this.finding(scope, {
          rule: keyFor(`compose-db-published:${port}`, path, mapping),
          location: path,
          severity: 'high',
          title: `docker-compose publica porta de banco/cache/fila no host: ${nome} (${port})`,
          description:
            `O compose publica a porta ${port} (${nome}) via \`ports:\` (linha ${i + 1}) sem prendê-la ao localhost, ` +
            `o que pode expor o serviço para fora do servidor. ${UFW_DOCKER}`,
          evidence: `linha ${i + 1}: ${line.trim()}`,
          recommendation:
            `Se só containers usam o ${nome}, troque \`ports:\` por \`expose: ["${port}"]\` (rede interna). ` +
            `Se o próprio servidor precisa acessar, prenda em localhost: \`"127.0.0.1:${port}:${port}"\`.`,
          proposedFix: {
            description:
              `No serviço do ${nome}, remova o mapeamento \`${mapping}\` e use \`expose: ["${port}"]\`, ` +
              `ou publique só no localhost com \`"127.0.0.1:${port}:${port}"\`.`,
            riskOfApplying:
              `PROPOSTA — revise antes. Se algum processo no HOST ou em outra máquina depende dessa porta publicada, ` +
              `a mudança pode quebrar essa conexão. Confirme quem usa o ${nome} antes de aplicar.`,
          },
        }))
      }
    })

    // 3b) Segredo em texto plano (literal, não interpolação `${VAR}`).
    lines.forEach((line, i) => {
      const varName = this.plaintextSecretVarName(line)
      if (!varName) return
      findings.push(this.finding(scope, {
        // Só o nome da variável: um id derivado do valor permitiria testar senhas fracas contra ele.
        rule: keyFor('compose-plaintext-secret', path, varName),
        location: path,
        severity: 'high',
        title: `Segredo em texto plano no docker-compose: ${varName}`,
        description:
          `A variável \`${varName}\` (linha ${i + 1}) tem um valor literal embutido no compose, não uma ` +
          `interpolação \`\${...}\`. Segredos versionados vazam pelo git/imagem. (O valor NÃO é exibido aqui.)`,
        // NUNCA ecoa o valor: só o nome da var + linha.
        evidence: `linha ${i + 1}: variável \`${varName}\` com valor literal (valor omitido por segurança)`,
        recommendation:
          `Mova o segredo para variável de ambiente externa (\`${varName}: \${${varName}}\`) ou docker secrets, ` +
          `e rotacione o valor já exposto.`,
        proposedFix: {
          description:
            `Substitua o valor literal por interpolação: \`${varName}: \${${varName}}\` e forneça o valor via ` +
            `\`.env\`/secret fora do versionamento. Rotacione o segredo, pois ele já esteve em texto plano.`,
          riskOfApplying:
            'PROPOSTA — revise antes. Trocar o valor por interpolação exige que a variável esteja definida no ' +
            'ambiente/.env; se não estiver, o container sobe sem o segredo. Defina-a antes de aplicar.',
        },
      }))
    })

    // 3c) Container rodando como root — heurística: há serviços e nenhum `user:`.
    if (this.hasServices(lines) && !lines.some(l => /^\s*user\s*:/i.test(l))) {
      findings.push(this.finding(scope, {
        rule: 'compose-no-user',
        location: path,
        severity: 'low',
        title: 'Containers possivelmente rodando como root',
        description:
          `O compose (${path}) define serviços mas nenhuma diretiva \`user:\`. Sem ela, os containers ` +
          `tendem a rodar como root, ampliando o impacto de um escape de container.`,
        evidence: 'nenhuma diretiva `user:` encontrada no compose com serviços',
        recommendation: 'Defina `user:` (UID não-root) em cada serviço ou no Dockerfile.',
        proposedFix: {
          description:
            'Adicione `user: "1000:1000"` (ou UID não-root apropriado) aos serviços, ou use `USER` no Dockerfile.',
          riskOfApplying:
            'PROPOSTA — revise antes. Rodar como não-root pode quebrar serviços que precisam de portas <1024 ' +
            'ou de permissões de arquivo/volume específicas. Teste cada serviço antes de aplicar amplamente.',
        },
      }))
    }

    return findings
  }

  // --- helpers ---------------------------------------------------------------

  /** Lê arquivo como texto; `null` quando ausente/ilegível (sub-check é pulado, não falha). */
  private async readTextOrSkipSubcheck(path: string): Promise<string | null> {
    try {
      return await readFile(path, 'utf8')
    } catch {
      return null
    }
  }

  /** `true` se a diretiva ssh está setada exatamente com o valor esperado (ignora comentários). */
  private sshDirectiveSet(text: string, directive: string, value: string): boolean {
    const re = new RegExp(`^\\s*${directive}\\s+${value}\\s*$`, 'im')
    return re.test(text)
  }

  /**
   * Portas de banco/cache/fila que a linha publica fora do localhost. Só a forma curta
   * (`[ip:]host:container`), em item de lista ou `ports: [...]`, para não confundir com o
   * host:porta de uma URL. `expose: ["5432"]` não tem mapeamento e não publica.
   */
  private publishedDbPorts(line: string): Array<{ port: number; nome: string; mapping: string }> {
    // Compose em linha: `db: { image: pg, ports: ["5432:5432"] }`. Só a lista de portas interessa.
    const inline = /[{,]\s*["']?ports["']?\s*:\s*(\[[^\]]*\])/.exec(line)?.[1]
    if (!inline && !/^\s*(?:-|ports\s*:|["'[])/.test(line)) return []
    const out: Array<{ port: number; nome: string; mapping: string }> = []
    for (const [mapping, ip, host, container] of (inline ?? line.replace(/\s#.*$/, '')).matchAll(PORT_MAPPING)) {
      if (ip && LOOPBACK.test(ip)) continue
      const db = DB_PORTS.find(d => coversPort(container, d.port)) ?? DB_PORTS.find(d => coversPort(host, d.port))
      if (db) out.push({ ...db, mapping })
    }
    return out
  }

  /** Nome da var de um segredo literal (não interpolação). `null` se não houver. */
  private plaintextSecretVarName(line: string): string | null {
    const m = line.match(/(\w*(?:PASSWORD|SECRET|TOKEN|API_KEY)\w*)\s*[:=]\s*(\S+)/i)
    if (!m) return null
    const value = m[2]
    // *_FILE aponta para um arquivo de docker secret: é a forma recomendada, não um segredo.
    if (/_FILE$/i.test(m[1])) return null
    // Interpolação pura (`${VAR}`, `$VAR`, `${VAR:-}`) ou obrigatória (`${VAR:?mensagem}`) não é
    // segredo literal. `${VAR:-valor}` continua acusado: o valor padrão está no arquivo.
    if (/^["']?\$(?:\w+|\{\w+(?::?-)?\})["']?$/.test(value) || /^["']?\$\{\w+:?\?/.test(value)) return null
    return m[1]
  }

  /** Há um bloco `services:` com pelo menos um serviço definido. */
  private hasServices(lines: string[]): boolean {
    const svcIdx = lines.findIndex(l => /^\s*services\s*:/i.test(l))
    if (svcIdx === -1) return false
    // Alguma linha indentada após `services:` que parece um nome de serviço.
    for (let i = svcIdx + 1; i < lines.length; i++) {
      const l = lines[i]
      if (/^\S/.test(l) && !/^\s*$/.test(l)) break // saiu do bloco services (top-level)
      if (/^\s+[\w.-]+\s*:\s*$/.test(l)) return true
    }
    return false
  }

  /** Monta um Finding com os campos invariantes do agente. */
  private finding(
    scope: ScanScope,
    f: {
      rule: string
      location: string
      severity: Severity
      title: string
      description: string
      evidence?: string
      recommendation: string
      proposedFix: ProposedFix
    },
  ): Finding {
    return {
      id: stableFindingId({ saas: scope.target.name, camada: this.category, rule: f.rule, location: f.location }),
      runId: scope.runId,
      agent: this.name,
      category: this.category,
      camada: this.category,
      severity: f.severity,
      title: f.title,
      description: f.description,
      evidence: f.evidence,
      recommendation: f.recommendation,
      proposedFix: f.proposedFix,
      createdAt: new Date(),
    }
  }
}
