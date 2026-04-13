# ARCHITECTURE.pt-BR.md — selinux-avc-audit-analyzer

Decisões de design, modelo de dados e arquitetura de integração.
Todas as decisões documentadas aqui foram tomadas durante a sessão inicial
de design e estão refletidas diretamente na implementação.

---

## 1. Filosofia de Dependências: somente stdlib

**Decisão:** Zero dependências Python externas. Apenas biblioteca padrão (Python 3.6+).

**Justificativa:**
- Esta ferramenta tem como alvo ambientes onde o SELinux está ativo e
  possivelmente mal configurado — frequentemente servidores sem acesso à internet,
  instalações mínimas de pacotes, ou ambientes isolados (air-gapped).
- Exigir `pip install` cria um problema de bootstrap: você precisa de um ambiente
  Python funcional para corrigir o sistema, mas o sistema pode estar bloqueado.
- `re`, `collections`, `argparse`, `html`, `json`, `subprocess`, `datetime`,
  `pathlib` cobrem toda a funcionalidade necessária sem comprometimento.
- Sem gerenciamento de ambiente virtual, sem variantes de `requirements-*.txt`,
  sem conflitos de dependências entre distribuições.
- Compatível com: RHEL 7+, SLES 15+, Fedora, Debian, Ubuntu, Arch —
  qualquer distro com Python 3.6+ e SELinux.

**Trade-offs aceitos:**
- Sem UI rica no terminal (tabelas, barras de progresso). Códigos ANSI usados manualmente.
- Templates HTML feitos com f-strings em vez de Jinja2. Mais verboso, mas
  totalmente transparente e sem preocupações de segurança com templates.

---

## 2. Relatório HTML: Arquivo Único Auto-Contido

**Decisão:** O relatório HTML é um arquivo único com todo o CSS e JS inline.
Sem referências a CDN externo, sem arquivos separados de estilo ou script.

**Justificativa:**
- Esta ferramenta é frequentemente usada em fluxos forenses e de resposta a
  incidentes onde o relatório precisa ser copiado para outra máquina.
- Servidores com SELinux em modo enforcing são frequentemente endurecidos e
  não têm acesso à internet.
- Um arquivo único portátil é o artefato correto para um relatório de segurança:
  pode ser anexado a um ticket, armazenado em um sistema de gestão de casos,
  ou aberto offline sem nenhuma dependência.
- Consistente com o modo standalone do `sys-inspector`, que também usa
  artefatos de saída auto-contidos.
- Os botões de cópia para área de transferência (base64) funcionam sem CDN.

**Trade-offs aceitos:**
- O arquivo HTML é maior que uma versão vinculada a CDN (~50KB vs ~5KB HTML puro).
- CSS e JS são embutidos de forma legível; não minificados. Legibilidade sobre tamanho.

---

## 3. Modelo de Privilégio: Sudo Explícito por Ação

**Decisão:**
- Análise (parsing, relatório) não requer root se `audit.log` for legível.
- Aplicar qualquer correção requer confirmação explícita de sudo por ação.
- A ferramenta nunca eleva privilégio automaticamente. Nunca chama `sudo`
  sem que o usuário confirme digitando `yes`.

**Justificativa:**
- Ferramentas de segurança que elevam silenciosamente são um risco de
  escalonamento de privilégio. Mesmo para operações "seguras" como `setsebool`,
  o usuário deve estar ciente de cada mudança feita no sistema.
- Um sudo explícito por ação cria uma trilha de auditoria natural:
  cada chamada ao `sudo` é registrada pelo pam_unix no log de auditoria do sistema.
  Isso é especialmente importante em ambientes regulados (PCI-DSS, SOX, LGPD).
- Usuários em ambientes restritos podem ter acesso `sudo` apenas a comandos
  específicos. O modelo por ação respeita essa granularidade.
- Separar leitura (sem root) de escrita (sudo explícito) segue o princípio
  do menor privilégio.

**Implementação:**
- `_run_with_sudo()` sempre exibe o comando exato antes de perguntar.
- O usuário deve digitar `yes` (não apenas Enter) para confirmar.
- `--dry-run` exibe os comandos sem executar — seguro para revisão em CI
  ou ao construir runbooks.
- `--interactive` com `--dry-run` é o fluxo recomendado para gerar um
  script shell com todas as correções aprovadas.

---

## 4. Design do Parser: Formato AVC do Kernel, Independente de Distro

**Decisão:** O parser tem como alvo o formato AVC do kernel Linux (subsistema LSA),
não qualquer wrapper específico de distribuição.

**Justificativa:**
- O formato AVC é definido pelo kernel e é idêntico em todas as distribuições.
  O daemon de auditoria (auditd) o escreve verbatim.
- Parsers específicos de distribuição precisariam de manutenção por distro.
- O regex `type=AVC msg=audit(...): avc: denied { perms } for fields`
  é estável entre as versões de kernel 2.6.x a 6.x+.

**Estrutura da linha AVC analisada:**
```
type=AVC msg=audit(TIMESTAMP:SERIAL): avc: denied { PERMS } for
  pid=N comm="NAME" [path="PATH"] [dest=PORT]
  scontext=USER:ROLE:TYPE:LEVEL
  tcontext=USER:ROLE:TYPE:LEVEL
  tclass=CLASS permissive=0|1
```

**Notas importantes do parser:**
- `path=` e `name=` são capturados separadamente (negações de rede usam `dest=`).
- `scontext` e `tcontext` são divididos em `:` para extrair o componente de tipo
  (índice 2), que é a chave primária de agrupamento.
- Entradas `permissive=1` são excluídas por padrão, incluídas com
  `--include-permissive`.

---

## 5. Categorias de Correção e Ordenação

**Decisão:** As correções são propostas em ordem de prioridade fixa, da mais
específica para a mais permissiva. O usuário sempre vê a opção mais segura primeiro.

**Ordem e justificativa:**

| Prioridade | Categoria | Risco | Justificativa |
|---|---|---|---|
| 1 | `setsebool -P` | médio | Boolean nomeado — bem definido, reversível, documentado |
| 2 | `semanage port` | baixo | Label de porta — escopo restrito, sem reescrita de política |
| 3 | `chcon` | baixo | Relabel temporário de arquivo — visível, fácil de reverter |
| 4 | `semanage fcontext` | baixo | Relabel permanente de arquivo — escopo limitado ao caminho |
| 5 | `audit2allow` | médio | Módulo customizado — opaco, concede o acesso exato negado |

**Base de dados de booleanos (`BOOLEAN_HINTS`):**
- Lista curada de tuplas `(stype_re, ttype_re, tclass_re, perm_re, [booleans], desc)`.
- Todo o matching usa `re.search` (correspondência de substring) para flexibilidade.
- Cobre: httpd, nginx, ftpd, samba, ssh, containers, NFS, MySQL, PostgreSQL,
  rsync, NIS.
- Padrões ordenados do mais específico (domínio exato) ao mais geral.
- Quando um hint corresponde, uma correção `setsebool -P boolean 1` é gerada
  por cada boolean na lista.

**Inferência de contexto de arquivo (`_STYPE_TO_FTYPE`):**
- Mapeia `(stype_pattern, tclass_pattern)` para um tipo de arquivo SELinux sugerido.
- Usado para correções `chcon` e `semanage fcontext`.
- Gera correções apenas se um caminho está registrado no grupo E um tipo alvo
  adequado pode ser inferido.
- Exemplo: `httpd_t` + `file` → `httpd_sys_content_t`.

**Fallback audit2allow:**
- Sempre gerado por último para cada grupo.
- Usa um padrão grep no audit.log para alimentar as linhas AVC corretas
  ao `audit2allow -M module_name`.
- Nome do módulo derivado do tipo de origem: `local_<stype>`.
- A explicação avisa explicitamente para revisar o arquivo `.te` antes de carregar.

---

## 6. Modelo de Dados

```
Linhas do audit.log
       |
       v
[parse_audit_log()] --> lista de AVCEntry
                              |
                              v
                      [group_entries()] --> lista de AVCGroup (ordenada por count)
                                                |
                                                v
                                       [propose_corrections()] --> dict{chave: [Correction]}
                                                |
                              +-----------------+-----------------+
                              |                 |                 |
                    [print_groups()]  [generate_html_report()]  [export_json()]
                    Saida terminal    HTML auto-contido           Arquivo JSON
                              |
                    [interactive_mode()]
                    Lista numerada + sudo
```

### AVCEntry

Linha bruta analisada. Campos espelham o formato AVC:
`timestamp, action, perms, pid, comm, path, name, dest, scontext, tcontext,
tclass, permissive, raw, stype, ttype`.

`stype` e `ttype` são os componentes de tipo extraídos de scontext/tcontext.

### AVCGroup

Conjunto agregado de AVCEntries compartilhando o mesmo `group_key()`:
`(stype, ttype, tclass, tuple(sorted(perms)))`.

Rastreia: `count`, `comms` (set), `paths` (set), `dests` (set),
`first_ts`, `last_ts`, até 10 `raw_entries` para exibição.

### Correction

Uma correção proposta para um grupo:
`category, command, description, risk, requires_root, explanation`.

`command` é sempre uma string de shell diretamente executável.
No modo interativo é passada para `sudo sh -c "command"`.

---

## 7. Design do Modo Interativo

**Fluxo:**
1. Construir uma lista indexada plana de todos os pares `(grupo, correção)`.
2. Exibir lista numerada com contexto de domínio, categoria, risco, comando.
3. Aceitar seleção: números, vírgula-separados, intervalos (`1-4`), ou `all`.
4. Para cada selecionado: exibir comando, perguntar `yes/no`, executar via `sudo sh -c`.
5. Reportar sucesso/falha por ação. Exibir resumo GRAND FINALE.

**Parsing da seleção:**
- Entrada dividida em `,`.
- Cada token é um inteiro simples ou um intervalo `lo-hi`.
- Tokens inválidos são ignorados com aviso, não com erro.
- Deduplicação preserva a ordem de seleção.

**Invocação do sudo:**
```python
subprocess.run(["sudo", "sh", "-c", command], check=False)
```
- `sh -c` trata comandos em pipeline (ex: `grep ... | audit2allow ...`).
- `check=False` para que um comando com falha não aborte toda a sessão.
- O código de retorno é reportado ao usuário.

---

## 8. Exportação JSON e Integração com sys-inspector

**Decisão:** A exportação JSON é o principal hook de integração para o sys-inspector.
Nenhum código do sys-inspector está presente neste repositório.

**Versão do schema:** `"1.0"` — incluída em toda exportação.

**Pontos de integração planejados (futuro):**
- **Modo standalone do sys-inspector:** embutir `selinux-avc-audit-analyzer` como
  plugin, ingerir o JSON, exibir negações no relatório unificado.
- **Modo cliente-servidor do sys-inspector:** enviar JSON de agentes remotos,
  agregar dados de negações centralmente.
- **Modo online do sys-inspector:** comparar fingerprints de negações contra
  uma baseline conhecida-boa buscada do servidor.

**Por que JSON e não importação de módulo Python?**
- Acoplamento fraco: `selinux-avc-audit-analyzer` permanece uma ferramenta standalone.
- Independente de linguagem: `sys-inspector` pode ser reescrito ou estendido
  sem alterar o parser.
- Schema versionado: mudanças quebráveis são detectáveis pelos consumidores.

---

## 9. Design dos Filtros

Os filtros são aplicados pós-agrupamento, pré-relatório. Isso significa que o
parser sempre lê o log completo; os filtros afetam apenas o que é exibido/reportado.

| Filtro | Aplicado contra |
|---|---|
| `--filter-domain PATTERN` | `group.stype` (regex search) |
| `--filter-ttype PATTERN` | `group.ttype` (regex search) |
| `--min-count N` | `group.count` |
| `--top N` | lista de grupos após ordenação, antes da proposta de correções |

As correções são propostas apenas para grupos que passam em todos os filtros.

---

## 10. Modo Colorido e Sem Cor

Os códigos ANSI são desabilitados automaticamente quando stdout não é um terminal
(`not sys.stdout.isatty()`). Isso garante saída limpa quando redirecionado para
`grep`, `less`, arquivos de log ou sistemas de CI.

`--no-color` força a desabilitação explicitamente, independentemente da detecção
de terminal.

---

## Versionamento

Tanto o wrapper quanto a ferramenta Python carregam constantes `VERSION` independentes.
A exportação JSON inclui `tool_version` e `schema_version` separadamente.
Isso permite que o schema evolua independentemente da versão da ferramenta.

Versões atuais:
- Wrapper Bash: `1.0.0`
- Ferramenta Python: `1.0.0`
- Schema JSON: `1.0`
