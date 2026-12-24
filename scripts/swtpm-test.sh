#!/usr/bin/env bash
# Integration test against a software TPM (swtpm in Docker). Never touches a real TPM.
# Usage: scripts/swtpm-test.sh [path-to-r2tpm]   (needs docker, openssl)
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=$(realpath "${1:-target/debug/r2tpm}")
PORT=${SWTPM_PORT:-23210}
NAME=rust2tpm-swtpm-test
WORK=$(mktemp -d); trap 'docker rm -f $NAME >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

docker image inspect rust2tpm-swtpm >/dev/null 2>&1 || docker build -q -t rust2tpm-swtpm scripts/swtpm >/dev/null
docker rm -f $NAME >/dev/null 2>&1 || true
docker run -d --name $NAME -p 127.0.0.1:$PORT:2321 rust2tpm-swtpm >/dev/null
sleep 2
R() { "$BIN" --device "tcp:127.0.0.1:$PORT" "$@"; }
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "ok   - $1"; }
bad()  { fail=$((fail+1)); echo "FAIL - $1"; }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
fails() { local name=$1 code=$2; shift 2; set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e; [ "$rc" = "$code" ] && ok "$name (exit $code)" || bad "$name (wanted $code, got $rc)"; }

cd "$WORK"; echo "hello tpm" > msg; head -c 5000 /dev/urandom > big; head -c 3000 /dev/urandom > plain
# --- read-only
check "info"                 R info
check "slots"                R slots
check "pcr read"             R pcr read --index 0,1
check "nv list"              R nv list
fails "pcr index out of range" 2 R pcr read --index 99
fails "nv read missing index"  5 R nv read 0x01000999
# --- hash
[ "$(echo -n abc | R hash)" = "$(echo -n abc | sha256sum | cut -d' ' -f1)" ] && ok "hash small" || bad "hash small"
[ "$(R hash -i big)" = "$(sha256sum big | cut -d' ' -f1)" ] && ok "hash sequence (5000 B)" || bad "hash sequence"
# --- keys
check "create ecc"  R key create --alg ecc-p256 --persist 0x81000001
check "create rsa"  R key create --alg rsa2048  --persist 0x81000002
check "create aes"  R key create --alg aes128   --persist 0x81000003
fails "create on used handle" 2 R key create --persist 0x81000001
[ "$(R key list --all --plain | wc -l)" = 3 ] && ok "no leaked transient handles" || bad "leaked handles"
# --- sign / verify (+ OpenSSL interop)
R key show 0x81000001 --plain > ecc.pem; R key show 0x81000002 --plain > rsa.pem
for k in 0x81000001 0x81000002; do
  check "sign+verify $k" bash -c "'$BIN' --device tcp:127.0.0.1:$PORT sign --key $k -i msg -o s.bin && '$BIN' --device tcp:127.0.0.1:$PORT verify --key $k -i msg --signature s.bin"
  fails "verify tampered $k" 4 bash -c "echo bad | '$BIN' --device tcp:127.0.0.1:$PORT verify --key $k --signature s.bin"
done
R sign --key 0x81000001 -i msg --format der -o e.der; check "openssl verifies ECDSA" openssl dgst -sha256 -verify ecc.pem -signature e.der msg
R sign --key 0x81000002 -i msg --format der -o r.sig; check "openssl verifies RSASSA" openssl dgst -sha256 -verify rsa.pem -signature r.sig msg
# --- encrypt / decrypt
echo secret | openssl pkeyutl -encrypt -pubin -inkey rsa.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 -out o.ct
[ "$(R decrypt --key 0x81000002 -i o.ct)" = secret ] && ok "TPM decrypts openssl OAEP" || bad "OAEP interop"
R encrypt --key 0x81000003 -i plain -o a.ct; R decrypt --key 0x81000003 -i a.ct -o a.out
cmp -s plain a.out && ok "aes roundtrip (3000 B)" || bad "aes roundtrip"
fails "encrypt with signing-only key" 2 R encrypt --key 0x81000001 -i msg
R clock --json | grep -q clock_ms && ok "clock reports counters" || bad "clock reports counters"
fails "rsa input too long"            2 bash -c "head -c 300 /dev/urandom | '$BIN' --device tcp:127.0.0.1:$PORT encrypt --key 0x81000002"
# --- passwords
printf 'keypw\n' > good.pw; printf wrong > bad.pw
R key create --alg ecc-p256 --persist 0x81000010 --key-auth-file good.pw >/dev/null
fails "sign without password"    4 R sign --key 0x81000010 -i msg -o /dev/null
fails "sign with wrong password" 4 R sign --key 0x81000010 -i msg --auth-file bad.pw -o /dev/null
check "sign with password"       R sign --key 0x81000010 -i msg --auth-file good.pw -o /dev/null
# --- Milestone 3: pcr extend, nv, quote, ek create
D=$(echo -n hello | sha256sum | cut -d' ' -f1)
EXPECT=$(printf '%064d' 0 | xxd -r -p | cat - <(echo -n "$D" | xxd -r -p) | sha256sum | cut -d' ' -f1)
R pcr extend --index 16 --digest "$D" >/dev/null 2>&1
[ "$(R pcr read --index 16 --plain | cut -f3)" = "$EXPECT" ] && ok "pcr extend matches independent hash" || bad "pcr extend value"
fails "pcr extend 0 without --force" 7 R pcr extend --index 0 --digest "$D" </dev/null
fails "pcr extend wrong digest length" 2 R pcr extend --index 16 --digest abcd
fails "nv define out of owner range" 2 R nv define 0x02000000 --size 4
check "nv define --dry-run changes nothing" R nv define 0x01000010 --size 64 --dry-run
[ "$(R nv list --plain | wc -l)" = 0 ] && ok "dry run left no index" || bad "dry run defined an index"
check "nv define" R nv define 0x01000010 --size 64
fails "nv define twice" 2 R nv define 0x01000010 --size 64
echo -n "hello nv" > nv.in; check "nv write" R nv write 0x01000010 -i nv.in
R nv read 0x01000010 -o nv.out >/dev/null 2>&1; [ "$(stat -c %s nv.out)" = 64 ] && head -c 8 nv.out | cmp -s nv.in - && ok "nv read returns what was written" || bad "nv roundtrip"
# --- jwt + serve
openssl ecparam -name prime256v1 -genkey -noout -out ca.key 2>/dev/null
for k in ecc:0x81000001 rsa:0x81000002; do
  n=${k%%:*}; h=${k##*:}
  openssl x509 -new -force_pubkey $n.pem -subj "/CN=r2tpm test $n" -signkey ca.key -days 2 -out $n.crt
  echo '{"sub":"device-1","nonce":"abc"}' > pl.json
  R jwt sign --key $h --cert $n.crt -p pl.json --expires-in 60 -o $n.jwt && ok "jwt sign $n" || bad "jwt sign $n"
  R jwt verify --cert $n.crt -i $n.jwt --json | grep -q '"valid": true' && ok "jwt verify $n" || bad "jwt verify $n"
  want=$(openssl x509 -in $n.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr A-F a-f)
  hdr=$(echo "$(cut -d. -f1 $n.jwt | tr '_-' '/+')==" | base64 -d 2>/dev/null || true)
  echo "$hdr" | grep -q "\"kid\":\"$want\"" && ok "jwt kid is the certificate fingerprint ($n)" || bad "jwt kid ($n)"
  t=$(cat $n.jwt); fails "jwt tampered payload rejected ($n)" 4 R jwt verify --cert $n.crt -i <(echo "${t%%.*}.eyJzdWIiOiJldmlsIn0.${t##*.}")
  R jwt sign --key $h --cert $n.crt -p pl.json --expires-in 60 -o - | R jwt verify --cert $n.crt >/dev/null 2>&1 && ok "jwt via pipe ($n)" || bad "jwt via pipe ($n)"
done
fails "jwt wrong certificate for key" 2 R jwt sign --key 0x81000001 --cert rsa.crt -p pl.json
fails "jwt token for other cert rejected" 4 R jwt verify --cert rsa.crt -i ecc.jwt
fails "jwt payload not an object" 2 bash -c "echo '[1]' | '$BIN' --device tcp:127.0.0.1:$PORT jwt sign --key 0x81000001 --cert ecc.crt"
R jwt sign --key 0x81000001 --cert ecc.crt -p pl.json --expires-in 0 -o old.jwt; sleep 1
fails "jwt expired token rejected" 4 R jwt verify --cert ecc.crt -i old.jwt
echo "0123456789abcdef-test-token" > tok.pw
"$BIN" --device tcp:127.0.0.1:$PORT serve --key 0x81000001 --cert ecc.crt --token-file tok.pw --listen 127.0.0.1:18443 >serve.log 2>&1 &
SRV=$!; sleep 1.5
H="Authorization: Bearer $(cat tok.pw)"
[ "$(curl -s http://127.0.0.1:18443/healthz)" = ok ] && ok "serve healthz" || bad "serve healthz"
curl -s http://127.0.0.1:18443/certificate | cmp -s - <(openssl x509 -in ecc.crt) && ok "serve certificate" || bad "serve certificate"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data '{}' http://127.0.0.1:18443/attest)" = 401 ] && ok "serve rejects missing token" || bad "serve auth"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data 'nope' -H "$H" http://127.0.0.1:18443/attest)" = 400 ] && ok "serve rejects bad payload" || bad "serve bad payload"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "$H" http://127.0.0.1:18443/nv)" = 404 ] && ok "serve has no nv endpoints" || bad "serve nv"
TOK=$(curl -s -X POST --data '{"sub":"web"}' -H "$H" http://127.0.0.1:18443/attest | sed -n 's/.*"token": "\([^"]*\)".*/\1/p')
[ -n "$TOK" ] && ok "serve attest" || bad "serve attest"
curl -s -X POST --data "$TOK" -H "$H" http://127.0.0.1:18443/verify | grep -q '"valid": true' && ok "serve verify" || bad "serve verify"
echo "$TOK" | R jwt verify --cert ecc.crt >/dev/null 2>&1 && ok "cli verifies a token issued by serve" || bad "cli verify of serve token"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST --data "${TOK%.*}.$(printf A%.0s $(seq 86))" -H "$H" http://127.0.0.1:18443/verify)" = 401 ] && ok "serve verify rejects tampered token" || bad "serve tampered"
curl -s -H "$H" http://127.0.0.1:18443/clock | grep -q clock_ms && ok "serve clock" || bad "serve clock"
U=http://127.0.0.1:18443; O="Origin: $U"
curl -s $U/ | grep -q 'name="token"' && ok "ui shows login when anonymous" || bad "ui login page"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$O" --data-urlencode "token=wrong-token-value" $U/login)" = 401 ] && ok "ui rejects wrong token" || bad "ui wrong token"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Origin: http://evil.example" --data-urlencode "token=$(cat tok.pw)" $U/login)" = 403 ] && ok "ui refuses cross-site login" || bad "ui csrf"
curl -s -c jar -o /dev/null -X POST -H "$O" --data-urlencode "token=$(cat tok.pw)" $U/login
grep -q "HttpOnly" jar && ok "ui session cookie is HttpOnly" || bad "ui cookie flags"
curl -s -b jar $U/ | grep -q 'r2tpm clock' && ok "ui dashboard after login" || bad "ui dashboard"
curl -s -b jar -X POST -H "$O" --data-urlencode 'payload={"sub":"<script>alert(1)</script>"}' $U/ui/attest > ui.html
grep -q 'ISSUED' ui.html && ! grep -q '<script>alert' ui.html && grep -q '&lt;script&gt;' ui.html && ok "ui signs and escapes output" || bad "ui sign/escape"
[ "$(curl -s -o /dev/null -w '%{http_code}' -b jar -X POST --data 'x=1' $U/ui/attest)" = 403 ] && ok "ui post without origin refused" || bad "ui origin required"
[ "$(curl -s -o /dev/null -w '%{http_code}' -b jar -H "$H" $U/clock)" = 200 ] && ok "api still works with bearer" || bad "api bearer"
[ "$(curl -s -o /dev/null -w '%{http_code}' -b jar -X POST --data '{}' $U/attest)" = 401 ] && ok "cookie does not grant API access" || bad "cookie vs api"
curl -s -b jar -X POST -H "$O" $U/logout -o /dev/null -c jar
curl -s -b jar $U/ | grep -q 'name="token"' && ok "ui logout" || bad "ui logout"
kill $SRV 2>/dev/null; wait $SRV 2>/dev/null || true
# --- license
openssl ecparam -name prime256v1 -genkey -noout -out issuer.key 2>/dev/null; openssl ec -in issuer.key -pubout -out issuer.pub 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out other.key 2>/dev/null; openssl ec -in other.key -pubout -out other.pub 2>/dev/null
IK="--issuer-key license-issuer-2026=issuer.pub"
R license fingerprint --plain | grep -q '^ek' && ok "license fingerprint lists the EK" || bad "license fingerprint"
check "license template" R license template --product edge -o lic.json
signlic() { R license canonicalize "$1" -o "$1.payload"; local s; s=$(openssl dgst -sha256 -sign "${3:-issuer.key}" "$1.payload" | base64 -w0); sed "s|\"value\": \"\"|\"value\": \"$s\"|" "$1" > "$2"; }
signlic lic.json signed.json
check "license valid" R license validate signed.json $IK --product edge
R license validate signed.json $IK --json | grep -q '"valid":true' && ok "license --json" || bad "license --json"
R license validate signed.json $IK --json | grep -q '"max_tags":5000' && ok "license prints signed data" || bad "license data"
sed 's/^ *//' signed.json > reformatted.json; check "license survives reformatting (RFC 8785)" R license validate reformatted.json $IK
sed 's/feature-a/feature-x/' signed.json > tampered.json; fails "license tampered entitlement" 4 R license validate tampered.json $IK
sed 's/"max_tags": 5000/"max_tags": 9000/' signed.json > tampered2.json; fails "license tampered data" 4 R license validate tampered2.json $IK
fails "license other issuer key" 4 R license validate signed.json --issuer-key license-issuer-2026=other.pub
fails "license unknown key id" 4 R license validate signed.json --issuer-key other-id=issuer.pub
fails "license wrong product" 4 R license validate signed.json $IK --product nope
fails "license expired (--time)" 4 R license validate signed.json $IK --time 2099-01-01T00:00:00Z
fails "license not yet valid (--time)" 4 R license validate signed.json $IK --time 2000-01-01T00:00:00Z
fails "license needs --issuer-key" 2 R license validate signed.json
sed "s|\"ek_fingerprint\": \"sha256:[0-9a-f]*\"|\"ek_fingerprint\": \"sha256:$(printf '0%.0s' $(seq 64))\"|" lic.json > othertpm.json; signlic othertpm.json othertpm.signed.json
fails "license for another TPM" 4 R license validate othertpm.signed.json $IK
check "license for another TPM, --no-device-check" R license validate othertpm.signed.json $IK --no-device-check
sed 's/"ES256"/"Ed25519"/' signed.json > ed.json; fails "license Ed25519 refused" 4 R license validate ed.json $IK
sed 's/"schema_version": 1,/"schema_version": 1, "schema_version": 1,/' signed.json > dup.json; fails "license duplicate key refused" 4 R license validate dup.json $IK
R license template --ek-alg ecc-p256 --product edge -o lic2.json && signlic lic2.json signed2.json && check "license bound to the ECC EK" R license validate signed2.json $IK
# --- license state (phase 2)
SD="$WORK/state"; L="--state-dir $SD"
fails "enroll refuses an invalid license" 4 R license enroll tampered.json $IK $L
check "license enroll" R license enroll signed.json $IK $L
[ "$(stat -c %a "$SD")" = 700 ] && ok "state dir is 0700" || bad "state dir mode"
fails "enroll twice refused" 2 R license enroll signed.json $IK $L
R license status $L --json | grep -q '"generation": 1' && ok "status after enroll" || bad "status after enroll"
sleep 1
R license checkpoint $L --json > cp.json; grep -q '"generation": 2' cp.json && grep -q '"slot": "b"' cp.json && ok "checkpoint writes slot b" || bad "checkpoint"
grep -q '"consumed_ms": [1-9]' cp.json && ok "checkpoint counts TPM time" || bad "checkpoint counts time"
mkdir -p snap; cp "$SD"/license-state-*.json snap/
R license checkpoint $L >/dev/null 2>&1 && ok "second checkpoint" || bad "second checkpoint"
mkdir -p cur; cp "$SD"/license-state-*.json cur/
cp snap/* "$SD"/; fails "restored old snapshot = rollback" 4 R license status $L
cp cur/* "$SD"/; check "current state accepted again" R license status $L
sed -i 's/"consumed_ms":[0-9]*/"consumed_ms":0/' "$SD"/license-state-a.json "$SD"/license-state-b.json
fails "edited consumed_ms rejected (MAC)" 4 R license status $L
cp cur/* "$SD"/; rm -f "$SD"/license-state-*.json
fails "deleted state fails closed" 4 R license status $L
cp cur/* "$SD"/; check "restored current state" R license status $L
R nv counter increment 0x01800001 >/dev/null 2>&1
fails "counter bumped behind our back = rollback" 4 R license checkpoint $L
fails "reenroll needs confirmation" 7 R --no-input license enroll signed.json $IK $L --reenroll
check "reenroll --force" R license enroll signed.json $IK $L --reenroll --force
cp cur/* "$SD"/; fails "pre-reenroll state rejected" 4 R license status $L
R license enroll signed.json $IK $L --reenroll --force >/dev/null 2>&1
R license status $L --json | grep -q '"generation": 1' && ok "fresh state after reenroll" || bad "fresh state after reenroll"
fails "status: unknown state dir = not enrolled? (counter exists)" 4 R license status --state-dir "$WORK/nowhere"
fails "status: other NV index, nothing there = not enrolled" 5 R license status --state-dir "$WORK/nowhere" --nv-index 0x01800099
fails "state key handle used by another key" 2 R license enroll signed.json $IK --state-dir "$WORK/s2" --nv-index 0x01800002 --state-key 0x81000001
fails "nv index outside owner range" 2 R license status $L --nv-index 0x01c00002
# --- license enforcement (phase 3)
tpmctl() { docker exec $NAME sh -c "export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321; $1" >/dev/null 2>&1; }
check "check: allow" R license check signed.json $IK $L
R license check signed.json $IK $L --json | grep -q '"decision":"ALLOW"' && ok "check --json decision" || bad "check --json decision"
R license check signed.json $IK $L --checkpoint --json | grep -q '"checkpoint_generation":2' && ok "check --checkpoint records state" || bad "check --checkpoint"
fails "check: calendar expiry" 8 R license check signed.json $IK $L --time 2099-01-01T00:00:00Z
fails "check: tampered license" 4 R license check tampered.json $IK $L
fails "check: renewed license needs reenroll" 4 R license check signed2.json $IK $L
fails "check: not enrolled" 5 R license check signed.json $IK --state-dir "$WORK/nowhere" --nv-index 0x01800099
mkdir -p snap3; cp "$SD"/license-state-*.json snap3/; R license checkpoint $L >/dev/null 2>&1
cp snap3/* "$SD"/; fails "check: restored snapshot = rollback" 4 R license check signed.json $IK $L
rm -f "$SD"/license-state-*.json; R license enroll signed.json $IK $L --reenroll --force >/dev/null 2>&1
R license template --runtime-limit-seconds 1 --product edge -o lic3.json && signlic lic3.json signed3.json
L3="--state-dir $WORK/s3 --nv-index 0x01800003 --state-key 0x81000181"
check "enroll with a 1 s runtime limit" R license enroll signed3.json $IK $L3
sleep 2; fails "check: runtime used up" 8 R license check signed3.json $IK $L3
tpmctl 'tpm2_shutdown -c; swtpm_ioctl --tcp 127.0.0.1:2322 -i; tpm2_startup -c'
R clock --json | grep -q '"clock_safe": true' && ok "orderly reboot keeps clockSafe" || bad "orderly reboot clockSafe"
fails "check after reboot, --epoch-policy strict" 9 R license check signed.json $IK $L --epoch-policy strict
R license check signed.json $IK $L --json | grep -q '"decision":"ALLOW"' && ok "check after reboot, continue counts" || bad "check after reboot (continue)"
check "checkpoint after reboot" R license checkpoint $L
tpmctl 'swtpm_ioctl --tcp 127.0.0.1:2322 -i; tpm2_startup -c'
fails "check after power cut: unsafe clock" 9 R license check signed.json $IK $L
check "check after power cut, --allow-unsafe-clock" R license check signed.json $IK $L --allow-unsafe-clock
for i in 1 2 3; do tpmctl 'swtpm_ioctl --tcp 127.0.0.1:2322 -i; tpm2_startup -c'; R license check signed.json $IK $L --allow-unsafe-clock >/dev/null 2>&1 || true; done
R lockout show --json | grep -q '"in_lockout": false' && ok "power cuts + license checks raise no DA lockout (noDA counter and key)" || bad "power cuts led to DA lockout"
check "license check after repeated power cuts" R license check signed.json $IK $L --allow-unsafe-clock
R lockout reset >/dev/null 2>&1 || true
# --- lockout
R lockout show --json | grep -q '"in_lockout": false' && ok "lockout show" || bad "lockout show"
check "lockout reset" R lockout reset
fails "lockout set needs a value" 2 R lockout set --force
fails "lockout set max-tries 0" 2 R lockout set --max-tries 0 --force
fails "lockout set confirmation" 7 R --no-input lockout set --max-tries 5
check "lockout set" R lockout set --max-tries 7 --interval 500 --recovery 1000 --force
R lockout show --json | grep -q '"max_tries": 7' && ok "lockout set took effect" || bad "lockout set took effect"
# --- nv counter
check "counter define" R nv counter define 0x01000030
fails "counter read before first increment" 5 R nv counter read 0x01000030
v1=$(R nv counter increment 0x01000030 --plain | awk '$1=="value"{print $2}')
v2=$(R nv counter increment 0x01000030 --plain | awk '$1=="value"{print $2}'); [ -n "$v1" ] && [ "$v2" = $((v1+1)) ] && ok "counter increments by one" || bad "counter increments ($v1 -> $v2)"
[ "$(R nv counter read 0x01000030 --plain | awk '$1=="value"{print $2}')" = "$v2" ] && ok "counter read" || bad "counter read"
fails "nv write refused on counter" 2 bash -c "echo x | '$BIN' --device tcp:127.0.0.1:$PORT nv write 0x01000030 -i -"
fails "counter cmd on ordinary index" 2 R nv counter read 0x01000010
R nv undefine 0x01000030 --force >/dev/null 2>&1 && ok "counter undefine" || bad "counter undefine"
fails "nv write larger than index" 2 R nv write 0x01000010 -i big
printf 'idxpw\n' > idx.pw; R nv define 0x01000011 --size 16 --index-auth-file idx.pw >/dev/null 2>&1
echo -n secret | R nv write 0x01000011 -i - --auth-file idx.pw >/dev/null 2>&1
[ "$(R nv read 0x01000011 --auth-file idx.pw --json | grep -c 736563726574)" = 1 ] && ok "nv with index password" || bad "nv index password"
fails "nv undefine without --force" 7 R nv undefine 0x01000010 </dev/null
check "nv undefine" R nv undefine 0x01000010 --force
R nv undefine 0x01000011 --force >/dev/null 2>&1
NONCE=$(openssl rand -hex 16)
R quote --key 0x81000001 --pcr 0,1,16 --nonce "$NONCE" --attest-out q.att --signature-out q.sig >/dev/null 2>&1
check "quote verifies" R verify --key 0x81000001 -i q.att --signature q.sig
head -c 64 q.att > q.bad; fails "tampered quote rejected" 4 R verify --key 0x81000001 -i q.bad --signature q.sig
fails "quote without --pcr" 2 R quote --key 0x81000001 --nonce 00
R ek create --alg rsa2048 --plain > ek_rsa.pem 2>/dev/null; R ek create --alg ecc-p256 --plain > ek_ecc.pem 2>/dev/null
docker exec $NAME sh -c 'export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321; cd /tmp
  tpm2_createek -c r.ctx -G rsa -u r.pub >/dev/null 2>&1 && tpm2_readpublic -c r.ctx -f pem -o r.pem >/dev/null 2>&1; tpm2_flushcontext -t >/dev/null 2>&1
  tpm2_createek -c e.ctx -G ecc256 -u e.pub >/dev/null 2>&1 && tpm2_readpublic -c e.ctx -f pem -o e.pem >/dev/null 2>&1
  tpm2_flushcontext -t >/dev/null 2>&1; cat r.pem' > ref_rsa.pem 2>/dev/null || true
docker exec $NAME cat /tmp/e.pem > ref_ecc.pem 2>/dev/null || true
cmp -s ek_rsa.pem ref_rsa.pem && ok "RSA EK identical to tpm2-tools" || bad "RSA EK differs from tpm2-tools"
cmp -s ek_ecc.pem ref_ecc.pem && ok "ECC EK identical to tpm2-tools" || bad "ECC EK differs from tpm2-tools"
check "ek create --persist" R ek create --alg rsa2048 --persist 0x81010001
[ "$(R ek list --plain | cut -f1)" = 0x81010001 ] && ok "ek list finds persisted EK" || bad "ek list"
fails "ek create ecc-p384 (unsupported)" 2 R ek create --alg ecc-p384
# --- built-in docs / man pages (no TPM needed)
check "docs index"            R docs
check "docs slots"            R docs slots
check "docs alias range_start" R docs range_start
fails "docs unknown topic"  2 R docs nosuchtopic
R docs --man-dir "$WORK/man" >/dev/null 2>&1; [ -f "$WORK/man/r2tpm.1" ] && [ -f "$WORK/man/r2tpm-handles.7" ] && ok "man pages generated" || bad "man pages"
# --- delete
fails "delete without --force (no tty)" 7 R key delete 0x81000003 </dev/null
check "delete --force"                   R key delete 0x81000003 --force
fails "delete again"                     5 R key delete 0x81000003 --force
echo; echo "$pass passed, $fail failed"; [ "$fail" = 0 ]
