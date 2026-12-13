# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [2.0.2] - 2026-12-13

### Alterado
- SID 1000002: `content:"libssh_"` (era `libssh`) - clientes `libssh2_*`
  (curl, SFTP, gerenciadores de arquivo) não casam mais (rev 5).
- README: exemplo de alerta regenerado (rev atual), resumo em inglês, demo no
  topo, lab sem referências a ambiente pessoal; auditoria da v1 movida para o
  CHANGELOG.
- Fixtures novas: limite exato (9 vs 10 sessões), rajada OpenSSH legítima,
  curl/libssh2 e paramiko.

### Adicionado
- `tools/group-by-hassh.sh`: agrupa o eve.json por HASSH entre origens
  diferentes (visão para ataque lento/distribuído).
- `host-detection/`: jail do fail2ban (sshd via systemd) e regra Sigma para
  o log do sshd.

## [2.0.1] - 2026-12-13

### Alterado
- `threshold: type both` embutido nas 5 regras (rev 4): `1 alerta por origem
  por minuto` depois do limiar, sem depender de configuração externa.
- `tests/run-tests.sh`: asserções passam a exigir **exatamente 1** alerta por
  SID no Hydra e no Medusa (e 0 no pcap legítimo), rodando com a configuração
  final das regras.

### Removido
- `threshold.config` e a seção correspondente no README (substituída pela
  explicação do `type both`).

## [2.0.0] - 2026-12-13

### Adicionado
- `threshold.config` com `type limit` (1 alerta por origem/minuto/SID) e teste
  correspondente em `tests/run-tests.sh` — o Hydra saiu de 135 para 3 alertas.
- Datasets de HASSH (`ssh-hassh-hydra.dat`, `ssh-hassh-medusa.dat`): novos
  fingerprints entram sem editar as regras.
- Matriz de CI com Suricata 6.0, 7.0 e 8.0 (validada localmente nas três).
- README: instalação via `suricata-update --local` (ou `rule-files`) e
  validação com `suricata -T` **sem** `-S`.

### Alterado
- SIDs 1000004/1000005 usam `dataset:isset` em vez de `content:` fixo (rev 3).
- Regras seguem no protocolo de aplicação `ssh`, com `detection_filter` e
  metadata MITRE (T1110/TA0006).

## [Anterior]

### Auditoria da v1 (movida do README, 2026-12-13)

| Problema da v1 | Evidência |
|---|---|
| Regras em múltiplas linhas não carregaram no Suricata 7.0.11 (`error parsing signature ... no rule options`) | `suricata -T` com a imagem `jasonish/suricata:7.0.11` |
| SIDs 1000002/1000003 casavam com `Failed password`/`Invalid user` no tráfego — conteúdo cifrado, impossível | Mesmas regras (1 linha/porta `any`) sobre pcap com >1.100 sessões do Hydra: **0 alertas**, apesar de >1.100 linhas `Failed password` no log do sshd |
| SID 1000004 ("conexão sem auth") casava com qualquer banner `SSH-`: disparava até em conexão legítima | Alertas também no pcap de cliente OpenSSH legítimo |
| README (v1) dizia "nenhuma regra usa `threshold`", mas a 1000004 usava | Contradição removida na v2 |
| Porta 22 fixa e lab inconsistente (alvo "só no tailnet", ataque para `192.168.56.101`, rede NAT) | Corrigido; v2 usa `alert ssh ... any` (camada de aplicação, qualquer porta — validado com pcap na porta 2222) |

- v1/v2 das regras: detecção por app-layer SSH (banner/HASSH + volume de
  sessões), após auditoria que mostrou serem impossíveis as regras baseadas em
  `Failed password` (conteúdo criptografado).
