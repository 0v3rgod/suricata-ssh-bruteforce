#!/usr/bin/env bash
# group-by-hassh: agrupa eventos SSH do eve.json por fingerprint HASSH e
# mostra quantas ORIGENS diferentes compartilham o mesmo cliente.
#
# Por que: as regras do Suricata contam por origem (by_src). Um ataque lento
# ou distribuido (1-2 sessoes por IP, IPs rotativos) fica abaixo do limiar,
# mas o HASSH do cliente costuma ser o MESMO entre as origens - agrupar por
# ele revela o ataque distribuido que as regras por origem nao veem.
#
# Uso: ./group-by-hassh.sh [eve.json]   (default: /var/log/suricata/eve.json)
# Requisitos: jq.
set -euo pipefail

EVE="${1:-/var/log/suricata/eve.json}"

jq -r 'select(.event_type=="ssh" and .ssh.client.hassh.hash)
       | [.ssh.client.hassh.hash, .src_ip] | @tsv' "$EVE" \
  | sort -u \
  | jq -R -s -r '
      split("\n") | map(select(length > 0) | split("\t") | {hassh: .[0], ip: .[1]})
      | group_by(.hassh)
      | map({hassh: .[0].hassh, origens: (map(.ip) | unique)})
      | sort_by(-(.origens | length))
      | .[]
      | "\(.origens | length) origem(ns)  \(.hassh)  \(.origens | join(", "))"'
