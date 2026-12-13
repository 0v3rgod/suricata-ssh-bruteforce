# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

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
- v1/v2 das regras: detecção por app-layer SSH (banner/HASSH + volume de
  sessões), após auditoria que mostrou serem impossíveis as regras baseadas em
  `Failed password` (conteúdo criptografado).
