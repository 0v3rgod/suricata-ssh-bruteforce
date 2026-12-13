# Suricata SSH Brute-Force Rules

[![test](https://github.com/0v3rgod/suricata-ssh-bruteforce/actions/workflows/test.yml/badge.svg)](https://github.com/0v3rgod/suricata-ssh-bruteforce/actions/workflows/test.yml)

Regras custom do Suricata para detectar **volume de sessões SSH** e
**fingerprint do cliente** (Hydra/libssh, Medusa) associados a ataques de
força bruta SSH — mapeadas para MITRE ATT&CK **T1110** (Brute Force).

> **Validação:** sintaxe e comportamento conferidos em 2026-12-13 com
> Suricata 6.0, 7.0 e 8.0 (Docker) contra pcaps reais versionados em
> `tests/fixtures/` — ver [Testes](#testes-reproduzíveis). O CI roda esses
> testes na matriz de versões a cada push/PR.

## O que estas regras detectam (e o que elas não detectam)

Depois da troca de chaves (KEX), **a autenticação SSH é criptografada**.
Strings como `Failed password` e `Invalid user` aparecem somente no log do
servidor (`auth.log`/`journal`/log de eventos), **nunca em texto claro no
tráfego** — para um IDS de rede, o conteúdo autenticado é indistinguível de
ruído cifrado. Portanto:

- ❌ Um IDS de rede **não** enxerga "senha falhou" nem "usuário inválido".
  Isso é detecção de **log do host** (fail2ban, SIEM sobre o journal) —
  ver [Detecção complementar no host](#detecção-complementar-no-host-log-do-sshd).
- ✅ Um IDS de rede **enxerga**, antes da criptografia: a versão/software
  do cliente (`ssh.proto`, `ssh.software`), o fingerprint **HASSH** da
  oferta de algoritmos do cliente (`ssh.hassh`, da mensagem `KEXINIT`) e a
  **frequência de sessões** por origem. É nisso que estas regras se baseiam.

### O que estava errado na v1 (auditoria de 2026-12-13)

| Problema da v1 | Evidência |
|---|---|
| Regras em múltiplas linhas não carregaram no Suricata 7.0.11 (`error parsing signature ... no rule options`) | `suricata -T` com a imagem `jasonish/suricata:7.0.11` |
| SIDs 1000002/1000003 casavam com `Failed password`/`Invalid user` no tráfego — conteúdo cifrado, impossível | Mesmas regras (1 linha/porta `any`) sobre pcap com >1.100 sessões do Hydra: **0 alertas**, apesar de >1.100 linhas `Failed password` no log do sshd |
| SID 1000004 ("conexão sem auth") casava com qualquer banner `SSH-`: disparava até em conexão legítima | Alertas também no pcap de cliente OpenSSH legítimo |
| README dizia "nenhuma regra usa `threshold`", mas a 1000004 usava | Contradição removida na v2 |
| Porta 22 fixa e lab inconsistente (alvo "só no tailnet", ataque para `192.168.56.101`, rede NAT) | Corrigido abaixo; v2 usa `alert ssh ... any` (camada de aplicação, qualquer porta — validado com pcap na porta 2222) |

## Regras incluídas (v2)

Todas usam o protocolo de aplicação `ssh` (não `tcp`/porta 22), com
`detection_filter: track by_src`, `rev:2`, prioridade explícita e metadata
MITRE (`mitre_technique_id T1110`, `mitre_tactic_id TA0006`).

| SID | Descrição | Trigger | Prio |
|-----|-----------|---------|------|
| 1000001 | Volume de sessões SSHv2 novas da mesma origem | ≥10 sessões/60s (`ssh.proto` = 2.0) | 2 |
| 1000002 | Cliente libssh (biblioteca do Hydra e de bots/scanners) | ≥5 sessões/60s com `ssh.software` contendo `libssh` | 2 |
| 1000003 | Cliente Medusa | ≥5 sessões/60s com `ssh.software` contendo `MEDUSA` | 1 |
| 1000004 | HASSH do Hydra/libssh no dataset `ssh-hassh-hydra.dat`* | ≥5 sessões/60s com HASSH na lista | 1 |
| 1000005 | HASSH do Medusa no dataset `ssh-hassh-medusa.dat`* | ≥5 sessões/60s com HASSH na lista | 1 |

\* HASSH é um MD5 da lista ordenada de algoritmos do cliente: muda com a
versão/configuração da biblioteca. Os valores ficam em datasets
(`ssh-hassh-*.dat`, base64, uma entrada por linha) em vez de fixos na regra:
para cobrir outro build, capture o hash real do `eve.json`
(`ssh.client.hassh.hash`) e adicione ao dataset — sem editar a regra. Ver
[Datasets de HASSH](#datasets-de-hassh).

## Instalação

```bash
# Regras + datasets de HASSH JUNTOS: a regra carrega o .dat relativo ao .rules
sudo cp ssh-bruteforce.rules ssh-hassh-hydra.dat ssh-hassh-medusa.dat /etc/suricata/rules/
sudo cp threshold.config /etc/suricata/
```

Em `/etc/suricata/suricata.yaml`:

```yaml
app-layer:
  protocols:
    ssh:
      enabled: yes
      hassh: yes            # sem isso, 1000004/1000005 nunca casam

vars:
  address-groups:
    HOME_NET: "[192.168.56.0/24]"   # inclua a sub-rede dos servidores SSH

threshold-file: /etc/suricata/threshold.config
```

> **Atenção:** o `suricata.yaml` padrão só carrega `suricata.rules` em
> `rule-files`. Copiar o arquivo para `/etc/suricata/rules/` e reiniciar
> **não basta**. Escolha um caminho:

**A) `suricata-update` (recomendado)** — mescla as regras locais no `suricata.rules`:

```bash
sudo suricata-update --local /etc/suricata/rules
sudo suricata -T          # valida a configuracao REAL (sem -S)
sudo systemctl restart suricata
```

**B) `rule-files`** — liste o arquivo no yaml:

```yaml
rule-files:
  - suricata.rules
  - ssh-bruteforce.rules
```

```bash
sudo suricata -T          # de novo: sem -S, valida a configuracao real
sudo systemctl restart suricata
```

`suricata -T -S arquivo` valida só o arquivo isolado, não a configuração que o
sensor realmente usa.

## Reduzindo o volume de alertas (threshold.config)

Sem limite, o `detection_filter` alerta a cada sessão acima do limiar: um único
ataque do Hydra gerou **135 alertas** (42 + 47 + 46). O `threshold.config`
incluso aplica `type limit, track by_src, count 1, seconds 60` por SID: um
alerta por origem por minuto, o ataque continua visível e o SIEM não é
inundado. Ajuste `seconds`/`count` conforme o seu ambiente.

## Datasets de HASSH

Os SIDs 1000004/1000005 casam contra `ssh-hassh-hydra.dat` e
`ssh-hassh-medusa.dat` via `dataset:isset,...,type string`. O formato é
base64, uma entrada por linha. Para adicionar um build novo:

```bash
# descobre o HASSH real do seu cliente:
jq -r 'select(.event_type=="ssh") | .ssh.client.hassh.hash' /var/log/suricata/eve.json | sort -u

# adiciona ao dataset (base64, sem newline no valor):
printf '%s' '<hassh-hex>' | base64 >> ssh-hassh-hydra.dat
sudo cp ssh-hassh-hydra.dat /etc/suricata/rules/
```

## Lab de referência (corrigido)

```
   Kali (atacante)                        Windows 11 (alvo)
   192.168.56.10                          192.168.56.101:22
        │                                       │
        └──── rede interna VirtualBox ──────────┘
              192.168.56.0/24 (promíscuo na eth0
              do Kali enxerga os quadros)
```

- **Rede:** *Internal Network* do VirtualBox (não NAT — com NAT as duas VMs
  não se alcançam em `192.168.56.0/24`).
- **`$HOME_NET`** inclui `192.168.56.0/24`.
- **Onde capturar:** o sensor precisa ver o TCP **antes** da criptografia
  (SPAN/TAP, segmento virtual em promíscuo ou interface do host). Se o SSH
  do alvo só é exposto pela tailnet, capture na interface do túnel
  (`tailscale0`) de quem termina o túnel: na `eth0` física só passaria o
  UDP/WireGuard externo, e o parser SSH não veria nada.
- **IDS:** Suricata 7.x no atacante (eth0 promíscua) ou, melhor, em sensor
  dedicado com mirror do segmento.

## Verificação manual no lab

```bash
# Ataque de teste (use uma lista pequena; o alvo é o IP do lab):
hydra -l admin -P wordlist.txt -s 22 ssh://192.168.56.101

# Quais SIDs dispararam de fato:
sudo jq -r 'select(.event_type=="alert") | .alert.signature_id' \
  /var/log/suricata/eve.json | sort | uniq -c
```

Esperado para Hydra: **1000001, 1000002** e, se o HASSH do seu build de
libssh estiver no dataset, **1000004**. Confira o HASSH real do seu build com
`jq -r 'select(.event_type=="ssh") | .ssh.client.hassh.hash'` e adicione-o ao
`ssh-hassh-hydra.dat` se necessário.

## Testes reproduzíveis

```bash
bash tests/run-tests.sh   # requer docker + jq; usa jasonish/suricata:7.0.11
SURICATA_IMAGE=jasonish/suricata:8.0 bash tests/run-tests.sh   # outra versao
```

Roda `suricata -T` e os pcaps de `tests/fixtures/` offline
(`suricata -r`), asseverando SIDs presentes/ausentes. Os pcaps são
capturas reais em loopback (sshd temporário na porta 2222, gerados por
`tests/generate-pcaps.sh` — requer `sshd`, `hydra`, `medusa`, `tcpdump`,
`sudo`; **não** roda em CI):

| Fixture | Cliente (banner / HASSH) | SIDs esperados |
|---------|--------------------------|----------------|
| `ssh-legit.pcap` | OpenSSH_10.6, 3 sessões | nenhum |
| `ssh-hydra.pcap` | `libssh_0.12.2` / `015322ee…`, ~52 sessões em 8s | 1000001, 1000002, 1000004 |
| `ssh-medusa.pcap` | `MEDUSA_1.0` / `57e4cc8e…`, 15 sessões | 1000001, 1000003, 1000005 |

Exemplo real de alerta (campos resumidos do `eve.json`, pcap do Medusa):

```json
{"timestamp":"2026-12-13T05:53:41.081894+0000","src_ip":"127.0.0.1","src_port":56148,"dest_ip":"127.0.0.1","dest_port":2222,
 "alert":{"signature_id":1000003,"rev":2,"signature":"SSH_BRUTEFORCE Frequent SSH sessions from MEDUSA client","category":"Attempted Administrator Privilege Gain","severity":1,"metadata":{"mitre_tactic_id":["TA0006"],"mitre_technique_id":["T1110"]}},
 "ssh_client":{"software":"MEDUSA_1.0"}}
```

## Falsos positivos e tuning

| SID | Falso positivo típico | Ajuste |
|-----|------------------------|--------|
| 1000001 | NAT/proxy compartilhado, bastion, automação que abre muitas sessões legítimas (config management, health-check) | Subir `count`, restringir a origem (`$EXTERNAL_NET`), ou correlacionar com o log do host antes de bloquear |
| 1000002 | Clientes legítimos sobre libssh (SFTP/file managers) abrindo >5 sessões/min | É o elo mais fraco: desabilitar se o ambiente usa libssh legitimamente; o HASSH (1000004) é mais específico |
| 1000003/1000005 | Praticamente nulo (Medusa é ferramenta de pentest) — só testes autorizados | Manter; investigar qualquer disparo |
| 1000004 | Outro cliente com o mesmo build de libssh+config gerando >5 sessões/min | Ajustar o dataset `ssh-hassh-*.dat` ao baseline do ambiente |

## Detecção complementar no host (log do sshd)

Falha de senha/usuário inválido se detecta onde o texto existe: no host.
No Linux, por exemplo:

```bash
sudo journalctl -u sshd -g 'Failed password|Invalid user'   # ou auth.log
```

Ou use fail2ban (jail `sshd`) / outra regra de SIEM sobre esse log para
bloquear a origem. Correlacione com os alertas de rede: **muitas sessões +
muitas falhas no log** = confiança alta; sessões sem falhas podem ser
automação legítima.

## Limitações

- **Ataque lento ou distribuído** (poucas sessões por origem, rotação de
  IPs/botnet) fica abaixo dos limiares `by_src`; o HASSH ajuda a correlacionar
  no SIEM por `ssh.client.hassh.hash`, mas a contagem entre origens não é
  feita por estas regras.
- **Banner é forjável** (`ssh.software`): um atacante pode reescrever a
  string. O HASSH é mais estável, mas também configurável por quem compila
  o cliente — trate fingerprint como indicativo, não identidade.
- Fingerprint exige enxergar banner+`KEXINIT`; sondas que só conectam e
  fecham podem não gerar os buffers `ssh.*`.
- A regra de volume (1000001) cobre **SSHv2** (`ssh.proto` 2.0); SSH-1.x é
  obsoleto e não é contado.
- Sem sensor no caminho em claro (antes do túnel/criptografia) ou sem o
  alvo em `$HOME_NET`, nada dispara — silenciosamente.

## Estrutura

```
ssh-bruteforce.rules          # regras v2 (uma por linha, MITRE T1110)
ssh-hassh-hydra.dat           # dataset de HASSH (base64) do Hydra/libssh
ssh-hassh-medusa.dat          # dataset de HASSH (base64) do Medusa
threshold.config              # 1 alerta por origem/minuto/SID
tests/run-tests.sh            # suricata -T + asserções sobre os pcaps
tests/generate-pcaps.sh       # regenera os fixtures (loopback, local)
tests/fixtures/*.pcap         # OpenSSH legítimo, Hydra, Medusa
.github/workflows/test.yml    # CI: matriz Suricata 6.0/7.0/8.0 a cada push/PR
```

## Licença

MIT — uso educacional/laboratório.
