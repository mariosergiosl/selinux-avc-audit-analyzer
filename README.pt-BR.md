# selinux-avc-audit-analyzer

Analisador de negações AVC do SELinux para qualquer distribuição Linux com SELinux ativo.

Lê o arquivo `/var/log/audit/audit.log`, agrupa negações por domínio de processo,
gera relatório HTML auto-contido e saída no terminal, propõe correções categorizadas
e as aplica interativamente com elevação explícita via sudo.

---

## Funcionalidades

- **Parser independente de distro** — utiliza o formato AVC do kernel Linux
  (subsistema LSA), não formatos específicos de distribuição.
- **Saída agrupada** — negações agregadas por `(stype, ttype, tclass, perms)`
  com contagem de ocorrências, nomes de processo, caminhos e portas de destino.
- **Relatório HTML auto-contido** — arquivo único, CSS/JS inline, tema escuro,
  busca por texto completo, seções recolhíveis por domínio, cópia de comandos
  em um clique. Funciona offline e pode ser copiado entre máquinas.
- **Saída no terminal** — cores ANSI, resumo estruturado com todas as correções.
- **Correções categorizadas**, da mais específica à mais permissiva:
  1. `setsebool -P` — habilita boolean SELinux conhecido
  2. `semanage port` — rotula porta com o tipo SELinux correto
  3. `chcon` — rotulagem temporária de arquivo
  4. `semanage fcontext` + `restorecon` — rotulagem permanente de arquivo
  5. `audit2allow` — gera módulo de política `.te` customizado (fallback)
- **Modo interativo** — lista numerada de todas as correções de todos os grupos;
  usuário seleciona por número, intervalo ou `all`; cada correção aplicada via
  confirmação explícita de sudo. A ferramenta nunca eleva privilégio silenciosamente.
- **Exportação JSON** — saída estruturada e versionada como hook de integração
  com `sys-inspector` (integração planejada, ainda não implementada).
- **Filtros** — `--filter-domain`, `--filter-ttype`, `--min-count`, `--top N`.
- **Zero dependências** — apenas biblioteca padrão do Python 3.6+.
  Sem pip, venv ou acesso à internet.

---

## Requisitos

| Componente | Obrigatório | Observação |
|---|---|---|
| Python 3.6+ | Sim | stdlib apenas |
| `/var/log/audit/audit.log` | Sim | leitura pelo usuário atual ou root |
| `audit2allow` | Não | para aplicar correções audit2allow |
| `semanage` | Não | para correções semanage port / fcontext |
| `setsebool` | Não | para correções boolean |
| `chcon`, `restorecon` | Não | para correções de contexto de arquivo |

**RHEL / Fedora / CentOS:**
```bash
dnf install policycoreutils policycoreutils-python-utils
```

**SLES / openSUSE:**
```bash
zypper install policycoreutils
```

**Debian / Ubuntu:**
```bash
apt install policycoreutils python3-policycoreutils
```

---

## Instalação

```bash
git clone https://github.com/mariosergiosl/selinux-avc-audit-analyzer.git
cd selinux-avc-audit-analyzer
chmod +x selinux-avc-audit-analyzer selinux_avc_audit_analyzer.py
```

Opcional — instalar no PATH:
```bash
sudo ln -sf "$(pwd)/selinux-avc-audit-analyzer" /usr/local/bin/
```

---

## Uso

```
selinux-avc-audit-analyzer [OPÇÕES]
```

### Opções

| Opção | Descrição |
|---|---|
| `--log PATH` | Caminho do audit.log (padrão: `/var/log/audit/audit.log`) |
| `--html [SAÍDA]` | Gera relatório HTML (padrão: `selinux-avc-report.html`) |
| `--json [SAÍDA]` | Exporta JSON (padrão: `selinux-avc-report.json`) |
| `--interactive, -i` | Aplica correções interativamente via sudo |
| `--dry-run` | Exibe comandos sem executar (use com `--interactive`) |
| `--include-permissive` | Inclui entradas AVC com `permissive=1` |
| `--include-granted` | Inclui entradas AVC com `granted` |
| `--filter-domain PADRÃO` | Filtra domínio de origem por regex |
| `--filter-ttype PADRÃO` | Filtra tipo alvo por regex |
| `--min-count N` | Exibe apenas grupos com >= N ocorrências |
| `--top N, -n N` | Exibe apenas os top N grupos por contagem |
| `--verbose, -v` | Inclui linhas AVC brutas na saída do terminal |
| `--no-color` | Desativa cores ANSI |
| `--version, -V` | Exibe versão |
| `--help, -h` | Exibe ajuda |

### Exemplos

```bash
# Analisa log padrão, saída apenas no terminal
selinux-avc-audit-analyzer

# Gera relatório HTML
selinux-avc-audit-analyzer --html

# Caminho de log customizado e nome de relatório customizado
selinux-avc-audit-analyzer --log /var/log/audit/audit.log.1 --html /tmp/relatorio.html

# Filtrar apenas o domínio httpd_t
selinux-avc-audit-analyzer --filter-domain httpd_t --html

# Modo interativo (prévia sem executar)
selinux-avc-audit-analyzer --interactive --dry-run

# Modo interativo (execução real — solicitará sudo por ação)
sudo selinux-avc-audit-analyzer --interactive

# Top 10 grupos com pelo menos 5 ocorrências
selinux-avc-audit-analyzer --top 10 --min-count 5 --verbose

# Exportar para integração com sys-inspector
selinux-avc-audit-analyzer --json /var/tmp/selinux-avc.json
```

---

## Categorias de Correção

### 1. setsebool (menor risco, mais específico)

Habilita um boolean SELinux conhecido que concede o acesso negado.
Verificado contra uma base de dados curada de mapeamentos domínio/boolean.

```bash
setsebool -P httpd_can_network_connect 1
```

### 2. semanage port

Rotula uma porta de rede com o tipo SELinux correto para que o domínio
de origem possa conectar ou vincular sem um módulo de política customizado.

```bash
semanage port -a -t http_port_t -p tcp 8080
```

### 3. chcon (temporário)

Rotula temporariamente um arquivo ou diretório com um tipo acessível
pelo domínio de origem. Perdido após `restorecon` ou relabel do sistema.
Use semanage fcontext para persistência.

```bash
chcon -t httpd_sys_content_t /srv/meuapp
```

### 4. semanage fcontext + restorecon (permanente)

Atualiza o banco de dados de contexto de arquivo do SELinux e rotula
o caminho permanentemente. Sobrevive a reinicializações e relabels do sistema.

```bash
semanage fcontext -a -t httpd_sys_content_t '/srv/meuapp(/.*)?'
restorecon -Rv /srv/meuapp
```

### 5. audit2allow (mais permissivo, último recurso)

Gera um módulo de política `.te` customizado a partir das linhas AVC brutas.
**Sempre revise o arquivo `.te` gerado antes de carregar com `semodule`.**

```bash
grep 'avc:.*denied.*httpd_t' /var/log/audit/audit.log \
  | audit2allow -M local_httpd_t && semodule -i local_httpd_t.pp
```

---

## Modelo de Privilégio

| Operação | Requer root? |
|---|---|
| Ler `/var/log/audit/audit.log` | Somente se o arquivo não for world-readable |
| Saída de análise (terminal e HTML) | Não |
| Aplicar qualquer correção | Sim — sudo explícito por ação |

A ferramenta **nunca eleva privilégio automaticamente**. Cada correção no modo
interativo exige que o usuário confirme digitando `yes` após visualizar o
comando `sudo` exato que será executado. O `sudo` registra cada invocação
no log de auditoria do sistema (pam_unix).

---

## Schema JSON

```json
{
  "schema_version": "1.0",
  "tool": "selinux-avc-audit-analyzer",
  "tool_version": "1.0.0",
  "generated_at": "2026-04-13T10:00:00",
  "hostname": "servidor01",
  "groups": [
    {
      "stype": "httpd_t",
      "ttype": "user_home_t",
      "tclass": "file",
      "perms": ["read", "open"],
      "count": 42,
      "comms": ["httpd"],
      "paths": ["/home/usuario/public_html/index.php"],
      "dests": [],
      "permissive": "0",
      "first_ts": "1713000000.123:100",
      "last_ts":  "1713086400.456:200",
      "corrections": [
        {
          "category": "setsebool",
          "command": "setsebool -P httpd_enable_homedirs 1",
          "description": "Enable boolean: httpd_enable_homedirs",
          "risk": "medium",
          "requires_root": true,
          "explanation": "Allow httpd to access user home directories"
        }
      ]
    }
  ]
}
```

---

## Integração Planejada: sys-inspector

Esta ferramenta foi projetada para futura integração com o
[sys-inspector](https://github.com/mariosergiosl/sys-inspector),
que suporta modos standalone, online e cliente-servidor.

A exportação JSON (`--json`) é o hook de integração estável. O schema é
versionado (`schema_version`) para garantir compatibilidade futura.

Nenhum código do sys-inspector está presente neste repositório ainda.

---

## Estrutura de Arquivos

```
selinux-avc-audit-analyzer/
├── selinux_avc_audit_analyzer.py   # Ferramenta Python 3 principal (stdlib only)
├── selinux-avc-audit-analyzer      # Wrapper Bash com verificações pré-flight
├── README.md                       # Documentação em inglês (en-US)
├── README.pt-BR.md                 # Este arquivo (pt-BR)
├── ARCHITECTURE.md                 # Decisões de design (en-US)
├── ARCHITECTURE.pt-BR.md           # Decisões de design (pt-BR)
└── requirements.txt                # Vazio — stdlib apenas
```

---

## Autor

Mario Luz
[https://github.com/mariosergiosl/selinux-avc-audit-analyzer](https://github.com/mariosergiosl/selinux-avc-audit-analyzer)
