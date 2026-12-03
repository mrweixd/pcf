#!/usr/bin/env bash
set -euo pipefail
mode=$1
root=$PWD
run=$(mktemp -d)
mkdir -p "$run/bin"
# The UPF needs the module for the running kernel.
if ! sudo modprobe gtp5g 2>/dev/null; then
  if [[ ! -d /lib/modules/$(uname -r)/build ]]; then
    sudo apt-get update -qq
    sudo apt-get install -y "linux-headers-$(uname -r)"
  fi
  make -C gtp5g -j2
  sudo insmod gtp5g/gtp5g.ko || { sudo modprobe udp_tunnel; sudo insmod gtp5g/gtp5g.ko; }
fi
sudo modprobe sctp
for nf in pcf bsf nrf; do
  (cd "$nf" && CGO_ENABLED=0 go build -o "$run/bin/$nf" ./cmd)
done
cd ci
pdu=test/goTest/it_pdusessionreleaserequest_test.go
python3 - "$pdu" <<'PY'
import sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text().replace('import (','import (\n "os"')
mark='// send NAS PDU Session Release Request'
assert s.count(mark)==1
setup = "// send NGAP PDU Session Resource Setup Response"
assert s.count(setup) == 1
s=s.replace(setup, """wire, err := ngapMessage.Parse(recvMsg[:n])
    require.NoError(t, err)
    setup, ok := wire.(*ngapMessage.PDUSessionResourceSetupRequest)
    require.True(t, ok)
    require.NotNil(t, setup.PDUSessionResourceSetupListSUReq)
    require.Len(t, setup.PDUSessionResourceSetupListSUReq.List, 1)
    payload := setup.PDUSessionResourceSetupListSUReq.List[0].PDUSessionNASPDU
    if payload == nil { payload = setup.NASPDU }
    require.NotNil(t, payload)
    nas, err := nasMessage.Parse(payload.Value, ue.NewSecCtx())
    require.NoError(t, err)
    dl, ok := nas.(*nasMessage.DLNASTransport)
    require.True(t, ok)
    require.NotNil(t, dl.PayloadCntr)
    gsm, err := nasMessage.ParseGSM(dl.PayloadCntr.Contents)
    require.NoError(t, err)
    accept, ok := gsm.(*nasMessage.PDUSessEstAccept)
    require.True(t, ok)
    addr, err := GetPDUAddress(accept)
    require.NoError(t, err)
    """+setup)
p.write_text(s.replace(mark,'''require.NoError(t, os.WriteFile("/root/test/pdu.ready", []byte(addr.String()), 0644))
    require.Eventually(t, func() bool { _, err := os.Stat("/root/test/pdu.release"); return err == nil }, 60*time.Second, 100*time.Millisecond)
    '''+mark))
PY
(cd test/goTest && CGO_ENABLED=0 go test -c -o "$run/bin/pdu.test" .)
# Maintain the official CI topology and replace only the candidate binaries/configs and the test client.
export RUN_DIR="$run" FREE5GC_CERT_DIR="$run/shared" NRF_PRIVATE_DIR="$run/private"
mkdir -p "$FREE5GC_CERT_DIR" "$NRF_PRIVATE_DIR"
cp -R cert/. "$FREE5GC_CERT_DIR/"
rm -f "$FREE5GC_CERT_DIR"/{root,nrf}.{key,pem}
export NRF_CONFIG_FILE="$PWD/config/nrfCfg.yaml"
[[ "$mode" == off ]] || export NRF_CONFIG_FILE="$PWD/config/nrfCfg.oauth.yaml"
sed -e 's/127.0.0.15/bsf.free5gc.org/g;s/127.0.0.10/nrf.free5gc.org/g;s/127.0.0.1:27017/db:27017/g' "$root/configs/config/bsfcfg.yaml" > "$run/bsfcfg.yaml"
sed -i '/^configuration:/a\  bsf:\n    enable: true' config/pcfCfg.yaml
export PCF_NF_INSTANCE_ID=37cd7af2-3dce-49fd-998b-74f348d64902
cat > "$run/compose.yaml" <<'YAML'
services:
  free5gc-nrf:
    volumes: ["${RUN_DIR}/bin/nrf:/free5gc/nrf:ro"]
  free5gc-pcf:
    volumes: ["${RUN_DIR}/bin/pcf:/free5gc/pcf:ro"]
    environment: { PCF_NF_INSTANCE_ID: "${PCF_NF_INSTANCE_ID}" }
  bsf:
    image: alpine:3.22
    working_dir: /free5gc
    command: ["/bin/bsf", "-c", "/config.yaml"]
    volumes: ["${RUN_DIR}/bin/bsf:/bin/bsf:ro", "${RUN_DIR}/bsfcfg.yaml:/config.yaml:ro", "${FREE5GC_CERT_DIR}:/free5gc/cert:ro"]
    networks:
      privnet:
        aliases: [bsf.free5gc.org]
        ipv4_address: 10.100.200.111
    depends_on:
      free5gc-nrf: {condition: service_healthy}
  it:
    build: !reset null
    image: alpine:3.22
    volumes: ["${RUN_DIR}/bin:/validation:ro"]
YAML
dc=(docker compose -f composes/docker-compose-ci-it.yaml -f "$run/compose.yaml")
"${dc[@]}" up -d --wait --wait-timeout 120 it bsf free5gc-webui
docker exec it apk add -q bash curl jq
docker exec -w /root/test it bash ./api-webconsole-subscribtion-data-action.sh post json/webconsole-subscription-data-it.json
docker exec it /validation/pdu.test -test.v -test.timeout=150s -test.run '^TestPDUSessionReleaseRequest$' > "$run/test.log" 2>&1 &
testpid=$!
for _ in {1..90}; do [[ -f test/pdu.ready ]] && break; kill -0 "$testpid" || break; sleep 1; done
if [[ ! -f test/pdu.ready ]]; then cat "$run/test.log"; exit 1; fi
mongo(){ docker exec mongodb mongo --quiet free5gc --eval "$1"; }
id=$(mongo 'var b=db.pcfBindings.findOne({supi:"imsi-208930000000001",dnn:"internet"}); if(b)print(b._id)')
[[ "$id" =~ ^[a-f0-9-]{36}$ ]] || { echo 'No BSF binding for active UE'; exit 1; }
url="http://10.100.200.111:8000/nbsf-management/v1/pcfBindings/$id"
auth=()
if [[ "$mode" == on ]]; then
  target=$(mongo 'print(db.NfProfile.findOne({nfType:"BSF"}).nfInstanceId)')
  nrfip=$("${dc[@]}" exec -T it getent hosts nrf.free5gc.org | awk 'NR==1 {print $1}')
  umask 077
  curl -fsS --max-time 8 -d "grant_type=client_credentials&nfInstanceId=$PCF_NF_INSTANCE_ID&nfType=PCF&targetNfType=BSF&targetNfInstanceId=$target&scope=nbsf-management" "http://$nrfip:8000/oauth2/token" | jq -er '"Authorization: Bearer "+(.access_token|select(length>0))' > "$run/auth"
  auth=(-H "@$run/auth")
fi
curl -fsS --max-time 8 "${auth[@]}" "$url" | jq -e --arg p "$PCF_NF_INSTANCE_ID" --arg ip "$(cat test/pdu.ready)" '.dnn=="internet" and .supi=="imsi-208930000000001" and .pcfId==$p and .ipv4Addr==$ip'
echo "BSF IPv4 matches UE NAS assignment $(cat test/pdu.ready)"
touch test/pdu.release
wait "$testpid" || { cat "$run/test.log"; exit 1; }
grep -F -- '--- PASS: TestPDUSessionReleaseRequest' "$run/test.log"
for _ in {1..15}; do
  status=$(curl -sS --max-time 3 "${auth[@]}" -o /dev/null -w '%{http_code}' "$url")
  if [[ "$status" == 404 ]]; then echo "Binding $id absent after PDU release"; exit 0; fi
  sleep 1
done
echo "Binding after release returned $status"; exit 1
