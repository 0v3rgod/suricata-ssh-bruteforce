#!/usr/bin/env bash
# Valida ssh-bruteforce.rules offline: sintaxe (suricata -T) + pcaps reais
# em tests/fixtures/ (gerados por tests/generate-pcaps.sh).
# Requisitos: docker, jq. Prova (opcional) em CI: SURICATA_IMAGE=...
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SURICATA_IMAGE:-jasonish/suricata:7.0.11}"
OUT="$(mktemp -d /tmp/suricata-ssh-tests.XXXXXX)"
trap 'rm -rf "$OUT"' EXIT

# HOME_NET=127.0.0.0/8 porque os fixtures foram capturados em loopback;
# -k none porque captures em `lo` têm checksum TCP inválido/0 (offload).
COMMON=(--set vars.address-groups.HOME_NET=[127.0.0.0/8]
        --set app-layer.protocols.ssh.hassh=yes)

run_suricata() { # $1=pcap $2=outdir [--set extras...]
  local pcap="$1" outdir="$2"; shift 2
  docker run --rm \
    -v "$REPO_ROOT:/repo:ro" -v "$outdir:/out" \
    "$IMAGE" suricata -k none -r "/repo/tests/fixtures/$pcap" \
    -S /repo/ssh-bruteforce.rules -l /out \
    -c /etc/suricata/suricata.yaml "${COMMON[@]}" "$@" >/dev/null 2>&1
}

count_sid() { # $1=eve.json $2=sid
  jq -c --argjson sid "$2" \
    'select(.event_type=="alert" and .alert.signature_id==$sid)' "$1" 2>/dev/null | wc -l
}

assert_present() { # $1=eve.json $2=sid $3=rotulo
  local n; n="$(count_sid "$1" "$2")"
  echo "  SID $2: $n alerta(s) ($3)"
  [ "$n" -ge 1 ] || { echo "FALHOU: esperado >=1 alerta para SID $2 ($3)"; return 1; }
}
assert_absent() { # $1=eve.json $2=sid $3=rotulo
  local n; n="$(count_sid "$1" "$2")"
  echo "  SID $2: $n alerta(s) ($3)"
  [ "$n" -eq 0 ] || { echo "FALHOU: esperado 0 alertas para SID $2 ($3)"; return 1; }
}
assert_count() { # $1=eve.json $2=sid $3=esperado $4=rotulo
  local n; n="$(count_sid "$1" "$2")"
  echo "  SID $2: $n alerta(s) ($4, esperado $3)"
  [ "$n" -eq "$3" ] || { echo "FALHOU: esperado $3 alerta(s) para SID $2 ($4)"; return 1; }
}

echo "== suricata -T (sintaxe/carregamento) =="
docker run --rm -v "$REPO_ROOT:/repo:ro" "$IMAGE" suricata -T \
  -S /repo/ssh-bruteforce.rules -c /etc/suricata/suricata.yaml "${COMMON[@]}" \
  2>&1 | grep -E 'Configuration provided|Loading signatures failed|error parsing' || true
docker run --rm -v "$REPO_ROOT:/repo:ro" "$IMAGE" suricata -T \
  -S /repo/ssh-bruteforce.rules -c /etc/suricata/suricata.yaml "${COMMON[@]}" \
  >/dev/null 2>&1 || { echo 'FALHOU: suricata -T'; exit 1; }
echo '  suricata -T OK'

echo '== ssh-legit.pcap (3 sessões OpenSSH: nenhum SID pode disparar) =='
mkdir -p "$OUT/legit"; run_suricata ssh-legit.pcap "$OUT/legit"
for sid in 1000001 1000002 1000003 1000004 1000005; do
  assert_absent "$OUT/legit/eve.json" "$sid" legit
done

echo '== ssh-hydra.pcap (Hydra/libssh_0.12.2: 1000001+1000002+1000004) =='
mkdir -p "$OUT/hydra"; run_suricata ssh-hydra.pcap "$OUT/hydra"
assert_present "$OUT/hydra/eve.json" 1000001 'volume de sessões'
assert_present "$OUT/hydra/eve.json" 1000002 'fingerprint libssh'
assert_present "$OUT/hydra/eve.json" 1000004 'HASSH Hydra'
assert_absent  "$OUT/hydra/eve.json" 1000003 'sem fingerprint Medusa'
assert_absent  "$OUT/hydra/eve.json" 1000005 'sem HASSH Medusa'

echo '== ssh-medusa.pcap (Medusa: 1000001+1000003+1000005) =='
mkdir -p "$OUT/medusa"; run_suricata ssh-medusa.pcap "$OUT/medusa"
assert_present "$OUT/medusa/eve.json" 1000001 'volume de sessões'
assert_present "$OUT/medusa/eve.json" 1000003 'fingerprint MEDUSA'
assert_present "$OUT/medusa/eve.json" 1000005 'HASSH Medusa'
assert_absent  "$OUT/medusa/eve.json" 1000002 'sem fingerprint libssh'
assert_absent  "$OUT/medusa/eve.json" 1000004 'sem HASSH Hydra'

echo '== threshold.config (1 alerta por origem/minuto/SID no Hydra) =='
mkdir -p "$OUT/threshold"
run_suricata ssh-hydra.pcap "$OUT/threshold" --set threshold-file=/repo/threshold.config
for sid in 1000001 1000002 1000004; do
  assert_count "$OUT/threshold/eve.json" "$sid" 1 'threshold limit'
done
assert_absent "$OUT/threshold/eve.json" 1000003 'sem fingerprint Medusa'
assert_absent "$OUT/threshold/eve.json" 1000005 'sem HASSH Medusa'

echo 'TODOS OS TESTES PASSARAM'
