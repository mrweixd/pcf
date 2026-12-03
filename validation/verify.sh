#!/usr/bin/env bash
set -euo pipefail
umask 077
mode=$1
export LIVE_BSF_ID=$(mktemp)
root=$PWD
run=$(mktemp -d)
mkdir -p "$run/cert"
for nf in pcf bsf nrf; do
  (cd "$nf" && go build -o "$run/$nf" ./cmd)
done
cp "$root"/configs/config/{pcf,bsf,nrf}cfg.yaml "$run/"
cd "$run"
export PCF_NF_INSTANCE_ID=37cd7af2-3dce-49fd-998b-74f348d64902
export LIVE_MODE="$mode" LIVE_NRF_CERT="$run/cert/nrf.pem" LIVE_PCF_CONFIG="$run/pcfcfg.yaml"
if [[ "$mode" == off ]]; then sed -i 's/oauth: true/oauth: false/' nrfcfg.yaml; fi
sed -i '/^configuration:/a\  nfHeartBeatTimer: 3' bsfcfg.yaml
declare -a children=()
cleanup(){
  for ((i=${#children[@]}-1;i>=0;i--)); do kill -TERM "${children[i]}" 2>/dev/null || true; done
}
trap cleanup EXIT
ready(){
  for _ in {1..60}; do
    kill -0 "$2" || return 1
    if (echo >/dev/tcp/"$1"/8000) 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}
for pair in 'nrf 127.0.0.10' 'bsf 127.0.0.15' 'pcf 127.0.0.7'; do
  read -r nf addr <<< "$pair"
  "./$nf" -c "$run/${nf}cfg.yaml" > "$nf.log" 2>&1 &
  pid=$!
  children+=("$pid")
  if ! ready "$addr" "$pid"; then grep -Ei 'error|fatal|panic' "$nf.log" | tail -12 || true; exit 1; fi
done
cp "$root/validation/binding_test.go.source" "$root/pcf/internal/sbi/consumer/live_binding_internal_test.go"
(cd "$root/pcf" && go test -count=1 -timeout=90s -run '^TestLiveBSFBinding$' -v ./internal/sbi/consumer)
id=$(cat "$LIVE_BSF_ID")
resource="/nnrf-nfm/v1/nf-instances/$id"
seen(){
  grep -F "$resource" nrf.log | grep -Eq "[|][[:space:]]*2[0-9]{2}[[:space:]]*[|].*[|][[:space:]]*$1[[:space:]]"
}
for _ in {1..100}; do if seen PATCH; then break; fi; sleep 1; done
seen PATCH || { echo 'BSF heartbeat PATCH missing'; exit 1; }
echo "NRF accepted heartbeat for $id"
kill -TERM "${children[1]}"
wait "${children[1]}"
seen DELETE || { echo 'NRF deregistration DELETE missing'; exit 1; }
mongo=$(docker ps --filter ancestor=mongo:7 -q)
[[ -n "$mongo" ]]
docker exec "$mongo" mongosh --quiet free5gc --eval "if(db.NfProfile.countDocuments({nfInstanceId:'$id'})!==0 || db.NfProfile.countDocuments({nfType:'PCF'})===0) quit(1)"
echo "NRF accepted deregistration; BSF profile absent and PCF present"
if [[ "$mode" == on ]]; then
  sed 's@cert/nrf.pem@cert/absent.pem@' bsfcfg.yaml > missing.yaml
  timeout -k 2 20 ./bsf -c "$run/missing.yaml" > missing.log 2>&1 && rc=0 || rc=$?
  [[ "$rc" != 124 ]]
  grep -Fq absent.pem missing.log
  if curl -fsS --max-time 2 'http://127.0.0.15:8000/nbsf-management/v1/'; then exit 1; fi
  echo "Missing NRF certificate reported; BSF refused service"
fi
