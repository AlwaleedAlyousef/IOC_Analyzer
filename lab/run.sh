#!/bin/bash
set -euo pipefail
mkdir -p /out
if [ -n "$(ls -A /out)" ]; then
  echo 'Output directory must be empty. Choose a new run directory.' >&2
  exit 1
fi
cp /app/lab/message.txt /out/message.txt
chmod 777 /out
capture=''; proxy=''; services=''
cleanup() {
  for pid in "$capture" "$proxy" "$services"; do
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  done
}
trap cleanup EXIT
zeek --version > /out/versions.txt
squid -v >> /out/versions.txt
python3 /app/lab/services.py > /out/services.log 2>&1 & services=$!
squid -N -f /app/lab/squid.conf > /out/squid-startup.log 2>&1 & proxy=$!
python3 - <<'PY'
import socket,time
for port in (53,8080,3128):
    if port==53:
        from dnslib import DNSRecord
        for _ in range(150):
            try:
                DNSRecord.question('ready.lab.test').send('127.0.0.1',53,timeout=.2)
                break
            except OSError: time.sleep(.1)
        else: raise SystemExit('DNS did not become ready')
    else:
        for _ in range(150):
            try:
                with socket.create_connection(('127.0.0.1',port),timeout=.5):
                    pass
                break
            except OSError: time.sleep(.1)
        else: raise SystemExit(f'Port {port} did not become ready')
PY
tcpdump -i lo -U -w /out/dns.pcap 'udp port 53' > /out/capture.log 2>&1 & capture=$!
sleep 1
kill -0 "$capture"
python3 - <<'PY'
from dnslib import DNSRecord
for name in ('portal.lab.test','blocked.lab.test','quiet.lab.test','portal.lab.test.evil.lab.test'):
    reply=DNSRecord.parse(DNSRecord.question(name).send('127.0.0.1',53,timeout=2))
    if not reply.rr: raise SystemExit('Missing DNS answer')
PY
for entry in 'portal.lab.test:8080/Login?Token=AbC' 'blocked.lab.test:8080/Blocked' 'portal.lab.test:8080/Forbidden' 'portal.lab.test.evil.lab.test:8080/Other'; do
 curl --silent --show-error --max-time 10 --noproxy '' --proxy http://127.0.0.1:3128 --output /dev/null --write-out '%{http_code}\n' "http://$entry" >> /out/http-statuses.txt
done
sleep 1
kill -INT "$capture"
wait "$capture" || true
capture=''
kill -TERM "$proxy"
wait "$proxy" || true
proxy=''
cd /out
zeek -C -r dns.pcap LogAscii::use_json=T
cd /app
python3 -m ioc_analyzer.unified /out/message.txt --dns /out/dns.log --proxy /out/access.log --output /out/investigation.json
python3 lab/verify.py /out/investigation.json
