#!/usr/bin/env bash
# Regenera os pcaps de teste em tests/fixtures/ capturando tráfego SSH real
# em loopback (127.0.0.1:2222) contra um sshd temporário.
#
# Requisitos (NÃO roda em CI): sshd, ssh, hydra, medusa, tcpdump, python3
# (paramiko), curl, sudo.
# Segurança: escuta só em 127.0.0.1, chaves temporárias em diretório mktemp,
# nenhum usuário do sistema é criado/alterado. Senhas tentadas são fictícias.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO_ROOT/tests/fixtures"
LAB="$(mktemp -d /tmp/ssh-fixture.XXXXXX)"
mkdir -p "$OUT"
cd "$LAB"

cleanup() {
  sudo pkill -f "$LAB/sshd_config" 2>/dev/null || true
  rm -rf "$LAB"
}
trap cleanup EXIT

printf '%s\n' wrong01 wrong02 wrong03 wrong04 wrong05 wrong06 wrong07 wrong08 wrong09 wrong10 wrong11 wrong12 wrong13 wrong14 wrong15 > pass.txt
ssh-keygen -t ed25519 -f hostkey_ed25519 -N '' -q
ssh-keygen -t rsa -b 2048 -f hostkey_rsa -N '' -q

cat > sshd_config <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $LAB/hostkey_ed25519
HostKey $LAB/hostkey_rsa
PidFile $LAB/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
UsePAM no
MaxAuthTries 1
LoginGraceTime 10
PerSourcePenalties no
LogLevel VERBOSE
EOF

sudo /usr/bin/sshd -t -f "$LAB/sshd_config"
sudo /usr/bin/sshd -D -e -f "$LAB/sshd_config" > sshd.log 2>&1 &
 sleep 1

capture_pid=''
start_capture() { # $1=arquivo $2=janela (s)
  sudo timeout -s INT "$2" tcpdump -i lo -nn -U -w "$OUT/$1" 'tcp port 2222' > "tcpdump-$1.log" 2>&1 &
  capture_pid=$!
  sleep 2
}
stop_capture() {
  wait "$capture_pid" 2>/dev/null || true
  capture_pid=''
  sudo chown "$(id -un)" "$OUT"/*.pcap 2>/dev/null || true
}

echo '== ssh-legit.pcap: 3 sessões do cliente OpenSSH =='
start_capture ssh-legit.pcap 12
for _ in 1 2 3; do
  ssh -p 2222 -o BatchMode=yes -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      testlegit@127.0.0.1 true 2>/dev/null || true
done
stop_capture

echo '== ssh-hydra.pcap: Hydra (libssh), janela de 15 s =='
start_capture ssh-hydra.pcap 25
rm -f hydra.restore
timeout 15 hydra -l testuser -P pass.txt -s 2222 -t 1 ssh://127.0.0.1 > hydra.log 2>&1 || true
stop_capture

# O Hydra abre dezenas de sessões repetindo a 1ª senha após o disconnect do
# servidor (MaxAuthTries 1); basta manter os primeiros 8 s do pcap.
python3 - "$OUT/ssh-hydra.pcap" <<'PY'
import struct, sys
path = sys.argv[1]
data = open(path, 'rb').read()
magic = data[:4]
endian = '<' if magic == b'\xd4\xc3\xb2\xa1' else '>'
out = bytearray(data[:24])
off, first, kept = 24, None, 0
while off + 16 <= len(data):
    ts_sec, ts_usec, incl, orig = struct.unpack_from(endian + 'IIII', data, off)
    end = off + 16 + incl
    if end > len(data):
        break
    if first is None:
        first = ts_sec + ts_usec / 1e6
    if ts_sec + ts_usec / 1e6 <= first + 8:
        out += data[off:end]
        kept += 1
    off = end
open(path, 'wb').write(out)
print(f'trim hydra: {kept} packets mantidos')
PY

echo '== ssh-medusa.pcap: Medusa, 15 credenciais =='
start_capture ssh-medusa.pcap 15
timeout 60 medusa -h 127.0.0.1 -n 2222 -u testuser -P pass.txt -M ssh > medusa.log 2>&1 || true
stop_capture

ssh_try() {
  ssh -p 2222 -o BatchMode=yes -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      testlegit@127.0.0.1 true 2>/dev/null || true
}

echo '== ssh-limit9.pcap / ssh-limit10.pcap: limite exato da 1000001 (9 vs 10) =='
for n in 9 10; do
  start_capture "ssh-limit$n.pcap" 14
  for _ in $(seq "$n"); do ssh_try; done
  sleep 2
  stop_capture
done

echo '== ssh-openssh-burst.pcap: rajada de 12 sessoes OpenSSH legitmas =='
start_capture ssh-openssh-burst.pcap 14
for _ in $(seq 12); do ssh_try; done
stop_capture

echo '== ssh-curl-libssh2.pcap: curl sftp (libssh2) x6 =='
start_capture ssh-curl-libssh2.pcap 12
for _ in $(seq 6); do
  curl -s -m 4 --user testuser:wrong sftp://127.0.0.1:2222/ >/dev/null 2>&1 || true
done
stop_capture

echo '== ssh-paramiko.pcap: 5 sessoes paramiko (cliente legitimo nao-OpenSSH) =='
start_capture ssh-paramiko.pcap 14
python3 - <<'PY' || true
import paramiko
for _ in range(5):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect('127.0.0.1', 2222, username='testuser', password='wrong',
                  timeout=5, allow_agent=False, look_for_keys=False)
    except Exception:
        pass
    finally:
        c.close()
PY
stop_capture

sudo pkill -f "$LAB/sshd_config" || true
trap - EXIT
rm -rf "$LAB"

echo '== resultado =='
for f in ssh-legit ssh-hydra ssh-medusa ssh-limit9 ssh-limit10 ssh-openssh-burst ssh-curl-libssh2 ssh-paramiko; do
  printf '%s: %s packets, banners: ' "$f" "$(tcpdump -nr "$OUT/$f.pcap" 2>/dev/null | wc -l)"
  tcpdump -nr "$OUT/$f" -A 2>/dev/null | grep -a -o 'SSH-2.0-[A-Za-z0-9_.-]*' | sort | uniq -c | tr '\n' ' '
  echo
done
