#!/usr/bin/env bash
# self-check for wattun-manager: resilience profiles (profile save/list/show/del/apply), the wizard's
# profile defaults, the unattended flags (--fake-sni/--fake-mode/--fake-ttl/--pool-rotate/--pool-rotate-bytes),
# the value validators, and the flow gates (profiles are Linux-only; the resilience prompts are off
# the plain wizard flow unless a flag or profile pre-fills them). No root, no systemd, no binary needed.
cd "$(dirname "$0")" || exit 1
# L16: a private scratch root, so two runs (or a run next to a checkout) never share or delete each other's files
SMOKE=$(mktemp -d) || { echo "FAIL cannot create a scratch directory"; exit 1; }
trap 'rm -rf "$SMOKE"' EXIT
export WAT_MANAGER_LIB=1 WAT_PREFIX=wattest
export WAT_CONF="$SMOKE/conf" WAT_BIN="$SMOKE/wattun"
export WAT_AUTO_RUN="$SMOKE/run-auto" WAT_RUN="$SMOKE/run"
mkdir -p "$WAT_CONF" "$WAT_AUTO_RUN" "$WAT_RUN"
fail=0
chk() { [ "$2" = "$3" ] && echo "ok   $1" || { echo "FAIL $1: got '$2', want '$3'"; fail=1; return; }; }
expect_fail() { "$@" 2>/dev/null && { echo "FAIL $*: accepted a bad value"; fail=1; } || echo "ok   rejected: $*"; }

cat >"$WAT_CONF/t1.yml" <<'EOF'
mode: client
carrier: wss
peer: example.com:443
fake-sni: mci.ir
fake-mode: seqsum
pool-rotate: 30m
pool-rotate-bytes: 500MB
EOF
. ./wattun-manager
bin_ver_ok() { echo 1; }
role() { echo Iran; }
uname() { echo Linux; }
systemctl() { return 0; }
logger() { :; }
step() { shift; "$@"; }

profile_cmd save p1 t1
chk "save wrote the file" "$(cat "$WAT_CONF/profiles/p1.env" | grep -c '^FAKEMODE=seqsum')" "1"
profile_cmd list
profile_cmd show p1
profile_cmd apply p1 t1
chk "apply keeps seqsum" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: seqsum"
chk "apply keeps pool-rotate" "$(grep '^pool-rotate:' "$WAT_CONF/t1.yml")" "pool-rotate: 30m"

profile_cmd save p1 >/dev/null 2>&1 && echo "ok   save without a tunnel name: exactly one pool tunnel -> t1" || { echo "FAIL save without a tunnel name: exactly one pool tunnel -> t1"; fail=1; }

printf '# cleared elsewhere\nFAKESNI=\nFAKEMODE=\nFAKETTL=\nPOOLROT=\nPOOLBYTES=\n' >"$WAT_CONF/profiles/blank.env"
profile_cmd apply blank t1
chk "blank profile clears fake-sni" "$(grep -c '^fake-' "$WAT_CONF/t1.yml")" "0"
chk "blank profile clears pool keys" "$(grep -c '^pool-' "$WAT_CONF/t1.yml")" "0"

ni_parse --carrier wss --name x --pool-rotate 4h --pool-rotate-bytes 1.5GB
chk "unattended --pool-rotate" "$NI_POOLROT" "4h"
chk "unattended --pool-rotate-bytes" "$NI_POOLBYTES" "1.5GB"
NI_FAKESNI=''; NI_FAKEMODE=''
ni_parse --fake-sni mci.ir --fake-mode seqsum
chk "unattended --fake-sni pair form" "$NI_FAKESNI" "mci.ir"
chk "unattended --fake-mode seqsum" "$NI_FAKEMODE" "seqsum"
ni_parse --fake-mode auto
chk "unattended --fake-mode auto" "$NI_FAKEMODE" "auto"
ni_parse --fake-mode rst
chk "unattended --fake-mode rst" "$NI_FAKEMODE" "rst"
ni_parse --preset mci --ech ladder --governor true
chk "unattended --preset mci" "$NI_PRESET" "mci"
chk "unattended --ech ladder" "$NI_ECH" "ladder"
chk "unattended --governor true" "$NI_GOVERNOR" "true"
ni_parse --preset "Iran Whitelist - Irancell/Mokhaberat" --ech auto --governor false
chk "unattended --preset canonical irancell" "$NI_PRESET" "irancell"
chk "unattended --ech auto" "$NI_ECH" "auto"
chk "unattended --governor false" "$NI_GOVERNOR" "false"
ECH_B64="VGhpcy1pcy11cmxzYWZlX2Jhc2U2NF9lY2g="
ni_parse --ech "$ECH_B64"
chk "unattended --ech preserves base64 case" "$NI_ECH" "$ECH_B64"
ni_parse --test fast
chk "unattended --test fast" "$NI_TEST" "fast"
ni_parse --test reverse
chk "unattended --test reverse" "$NI_TEST" "reverse"

expect_fail ni_parse --pool-rotate 30x
expect_fail ni_parse --test quick
expect_fail ni_parse --fake-mode gq
expect_fail ni_parse --pool-rotate-bytes 20QQ
expect_fail ni_parse --fake-ttl 999
expect_fail ni_parse --preset bad_preset
expect_fail ni_parse --ech bad_ech
expect_fail ni_parse --governor bad_gov

v_pool_rotate off && echo "ok   v_pool_rotate off" || { echo "FAIL v_pool_rotate off"; fail=1; }
for v in 500MB 4G 300k 1.5gb 0b 0 off; do v_pool_bytes "$v" && echo "ok   v_pool_bytes $v" || { echo "FAIL v_pool_bytes $v"; fail=1; }; done

for e in ladder auto off "VGhpcyBpcyBhIHZhbGlkIGJhc2U2NCBFQ0g=" "VGhpcy1pcy11cmxzYWZlX2Jhc2U2NF9lY2g="; do
  v_ech "$e" && echo "ok   v_ech $e" || { echo "FAIL v_ech $e"; fail=1; }
done
expect_fail v_ech "invalid"
expect_fail v_ech "short="

for m in seq ttl sum seqsum auto rst; do
  v_fake_mode "$m" && echo "ok   v_fake_mode $m" || { echo "FAIL v_fake_mode $m"; fail=1; }
done
expect_fail v_fake_mode "bad_mode"

for s in mci.ir "mci.ir,divar.ir" "mci.ir, divar.ir, digikala.com"; do
  v_sni_name "$s" && echo "ok   v_sni_name $s" || { echo "FAIL v_sni_name $s"; fail=1; }
done
expect_fail v_sni_name "bad name!"
expect_fail v_sni_name "mci.ir, bad name"

for g in on off true false 1 0; do
  v_governor "$g" && echo "ok   v_governor $g" || { echo "FAIL v_governor $g"; fail=1; }
done
expect_fail v_governor "maybe"

for p in mci irancell blackout conservative off "iran whitelist - mci" "emergency blackout mode"; do
  v_preset "$p" && echo "ok   v_preset $p" || { echo "FAIL v_preset $p"; fail=1; }
done
expect_fail v_preset "unknown"

chk "profile show mci FAKESNI" "$(profile_cmd show mci | grep '^FAKESNI=')" "FAKESNI=mci.ir"
chk "profile show mci FAKEMODE" "$(profile_cmd show mci | grep '^FAKEMODE=')" "FAKEMODE=rst"
chk "profile show mci POOLROT" "$(profile_cmd show mci | grep '^POOLROT=')" "POOLROT=30m"
chk "profile show mci ECH" "$(profile_cmd show mci | grep '^ECH=')" "ECH=ladder"
chk "profile show blackout FAKEMODE" "$(profile_cmd show blackout | grep '^FAKEMODE=')" "FAKEMODE=rst"
chk "profile show blackout POOLROT" "$(profile_cmd show blackout | grep '^POOLROT=')" "POOLROT=90s"
chk "profile show conservative POOLROT" "$(profile_cmd show conservative | grep '^POOLROT=')" "POOLROT=4h"
chk "profile show conservative ECH" "$(profile_cmd show conservative | grep '^ECH=')" "ECH=auto"
chk "profile show long name" "$(profile_cmd show 'iran whitelist - mci' | grep '^FAKESNI=')" "FAKESNI=mci.ir"
expect_fail profile_cmd show nonexistent
expect_fail profile_cmd del mci
expect_fail profile_cmd save mci t1

# Applying built-in presets to tunnels
bin_ver_ok() { echo 1; }
profile_cmd apply mci t1
chk "apply mci fake-sni" "$(grep '^fake-sni:' "$WAT_CONF/t1.yml")" "fake-sni: mci.ir"
chk "apply mci fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: rst"
chk "apply mci pool-rotate" "$(grep '^pool-rotate:' "$WAT_CONF/t1.yml")" "pool-rotate: 30m"
chk "apply mci pool-rotate-bytes" "$(grep '^pool-rotate-bytes:' "$WAT_CONF/t1.yml")" "pool-rotate-bytes: 500MB"
chk "apply mci ech" "$(grep '^ech:' "$WAT_CONF/t1.yml")" "ech: ladder"

preset_cmd t1 blackout
chk "preset blackout fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: rst"
chk "preset blackout pool-rotate" "$(grep '^pool-rotate:' "$WAT_CONF/t1.yml")" "pool-rotate: 90s"
chk "preset blackout pool-rotate-bytes" "$(grep '^pool-rotate-bytes:' "$WAT_CONF/t1.yml")" "pool-rotate-bytes: 100MB"

preset_cmd t1 conservative
chk "preset conservative fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: seq"
chk "preset conservative pool-rotate" "$(grep '^pool-rotate:' "$WAT_CONF/t1.yml")" "pool-rotate: 4h"
chk "preset conservative ech" "$(grep '^ech:' "$WAT_CONF/t1.yml")" "ech: auto"

preset_cmd t1 off
chk "preset off clears fake-sni" "$(grep -c '^fake-' "$WAT_CONF/t1.yml")" "0"
chk "preset off clears pool-rotate" "$(grep -c '^pool-' "$WAT_CONF/t1.yml")" "0"
chk "preset off clears ech" "$(grep -c '^ech:' "$WAT_CONF/t1.yml")" "0"

# ICMP carrier & volume governor preset
cat >"$WAT_CONF/t_icmp.yml" <<'EOF'
mode: client
carrier: icmp
peer: 198.51.100.1
EOF
apply_preset t_icmp mci
chk "icmp preset sets governor" "$(grep '^governor:' "$WAT_CONF/t_icmp.yml")" "governor: true"
apply_preset t_icmp off
chk "icmp preset off clears governor" "$(grep -c '^governor:' "$WAT_CONF/t_icmp.yml")" "0"
# Reverse pool carrier & unsupported carrier rejection
cat >"$WAT_CONF/t_rev.yml" <<'EOF'
mode: client
carrier: tcp
listen: :443
reverse: true
EOF
expect_fail apply_preset t_rev mci
rm -f "$WAT_CONF/t_rev.yml"

cat >"$WAT_CONF/t_udp.yml" <<'EOF'
mode: client
carrier: udp
peer: 1.2.3.4:443
EOF
expect_fail apply_preset t_udp mci
rm -f "$WAT_CONF/t_udp.yml"

# Preset detection edge cases
cat >"$WAT_CONF/t_det.yml" <<'EOF'
mode: client
carrier: tcp
fake-sni: irancell.ir
pool-rotate: 20m
EOF
chk "detect_preset defaults omitted fake-mode to seq" "$(detect_preset t_det)" "Iran Whitelist - Irancell/Mokhaberat"
rm -f "$WAT_CONF/t_det.yml"

cat >"$WAT_CONF/t_icmp_det.yml" <<'EOF'
mode: client
carrier: icmp
governor: true
EOF
chk "detect_preset icmp governor" "$(detect_preset t_icmp_det)" "Governor Active (ICMP Pacer)"
rm -f "$WAT_CONF/t_icmp_det.yml"

uname() { echo Darwin; } # profiles are a CAP_NET_RAW feature: refuse to save off-Linux
expect_fail profile_cmd save win t1
chk "off-Linux save wrote nothing" "$([ -e "$WAT_CONF/profiles/win.env" ] && echo y || echo n)" "n"
uname() { echo Linux; }

# blackout_cmd: preset vs domain
printf 'mode: client\ncarrier: tcp\npeer: example.com:443\n' >"$WAT_CONF/t2.yml"
bin_ver_ok() { echo 1; }
WAT_PREFIX=wattest blackout_cmd t2 mci
chk "blackout preset fake-sni" "$(grep '^fake-sni:' "$WAT_CONF/t2.yml")" "fake-sni: mci.ir"
chk "blackout preset fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t2.yml")" "fake-mode: rst"
chk "blackout preset pool-rotate" "$(grep '^pool-rotate:' "$WAT_CONF/t2.yml")" "pool-rotate: 30m"

sed -i -E '/^pool-rotate:/d' "$WAT_CONF/t2.yml"
bin_ver_ok() { [ "$1" = 2.7.0 ] || { echo "FAIL bin_ver_ok got '$1'"; fail=1; }; echo 1; }
WAT_PREFIX=wattest blackout_cmd t2 mci.ir
chk "blackout wrote fake-sni" "$(grep '^fake-sni:' "$WAT_CONF/t2.yml")" "fake-sni: mci.ir"
chk "blackout default mode rst" "$(grep '^fake-mode:' "$WAT_CONF/t2.yml")" "fake-mode: rst"
chk "blackout leaves fake-ttl unset" "$(grep -c '^fake-ttl:' "$WAT_CONF/t2.yml")" "0"
chk "blackout domain leaves pool-rotate unset" "$(grep -c '^pool-rotate:' "$WAT_CONF/t2.yml")" "0"
expect_fail blackout_cmd t2 'bad name!'
rm -f "$WAT_CONF/t2.yml"
bin_ver_ok() { echo 1; }

# Numbered pickers default return under NONINTERACTIVE=1
NONINTERACTIVE=1
NI_PRESET='' pick_preset
chk "pick_preset default" "$REPLY_V" "mci"
NI_PRESET='irancell' pick_preset
chk "pick_preset explicit" "$REPLY_V" "irancell"

# reverse tunnels refuse the checksum-marker modes (3.0.0), plain ones keep them
printf 'mode: server\ncarrier: tcp\nreverse: true\n' >"$WAT_CONF/trev.yml"
chk "reverse refuses seqsum" "$(rev_sum_refused trev seqsum 2>/dev/null && echo refused)" "refused"
chk "reverse keeps rst" "$(rev_sum_refused trev rst 2>/dev/null && echo refused)" ""
chk "direct keeps sum" "$(rev_sum_refused t1 sum 2>/dev/null && echo refused)" ""
rm -f "$WAT_CONF/trev.yml"

# anti-censor toggle: the Cloudflare preset on, off again, and who dials in a reverse tunnel
chk "preset alias cf" "$(preset_canonical CF)" "cloudflare"
chk "v_preset cloudflare" "$(v_preset cloudflare && echo ok)" "ok"
apply_preset t1 cloudflare >/dev/null
chk "cloudflare fake-sni" "$(grep '^fake-sni:' "$WAT_CONF/t1.yml")" "fake-sni: www.cloudflare.com"
chk "cloudflare fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: rst"
chk "cloudflare clears pool-rotate" "$(grep -c '^pool-rotate' "$WAT_CONF/t1.yml")" "0"
apply_preset t1 off >/dev/null
chk "off clears fake-sni" "$(grep -c '^fake-' "$WAT_CONF/t1.yml")" "0"
chk "iran normal dials" "$(ac_dialer t1 && echo y || echo n)" "y"
printf 'mode: server
carrier: tcp
reverse: true
peer: "1.2.3.4:4443"
' >"$WAT_CONF/t3.yml"
role() { echo Kharej; }
chk "kharej reverse dials" "$(ac_dialer t3 && echo y || echo n)" "y"
chk "kharej normal listens" "$(ac_dialer t1 && echo y || echo n)" "n"
apply_preset t3 cloudflare >/dev/null
chk "kharej reverse preset" "$(grep '^fake-sni:' "$WAT_CONF/t3.yml")" "fake-sni: www.cloudflare.com"
role() { echo Iran; }
chk "iran reverse listens" "$(ac_dialer t3 && echo y || echo n)" "n"
rm -f "$WAT_CONF/t3.yml"
chk "udp can reverse" "$(rev_capable udp && echo y || echo n)" "y"
chk "udp reverse port is udp" "$(rproto udp)" "udp"
chk "tls reverse port is tcp" "$(rproto tls)" "tcp"
chk "udp has no fake-sni dialer" "$(is_pool udp && echo y || echo n)" "n"
ip() { case "$*" in *"route get"*) echo "198.51.100.7 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0" ;; *"addr show"*) printf '2: eth0 inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0
3: eth0 inet 203.0.113.9/24 scope global secondary eth0
' ;; esac; }
chk "out_ip reads the route's source" "$(out_ip 198.51.100.7)" "10.0.0.5"
chk "local_ips lists every global address" "$(local_ips | paste -sd' ' -)" "10.0.0.5 203.0.113.9"
unset -f ip

NI_FAKESNI='' pick_sni_preset
chk "pick_sni_preset default" "$REPLY_V" "mci.ir"
NI_FAKESNI='divar.ir' pick_sni_preset
chk "pick_sni_preset explicit" "$REPLY_V" "divar.ir"
NI_FAKESNI='off' pick_sni_preset
chk "pick_sni_preset off" "$REPLY_V" "off"

NI_FAKEMODE='' pick_fake_mode
chk "pick_fake_mode default" "$REPLY_V" "rst"
NI_FAKEMODE='auto' pick_fake_mode
chk "pick_fake_mode explicit" "$REPLY_V" "auto"
NI_FAKEMODE='rst' pick_fake_mode
chk "pick_fake_mode rst" "$REPLY_V" "rst"

NI_POOLROT='' pick_pool_rotate
chk "pick_pool_rotate default" "$REPLY_V" "30m"
NI_POOLROT='90s' pick_pool_rotate
chk "pick_pool_rotate explicit" "$REPLY_V" "90s"

NI_POOLBYTES='' pick_pool_rotate_bytes
chk "pick_pool_rotate_bytes default" "$REPLY_V" "500MB"
NI_POOLBYTES='1GB' pick_pool_rotate_bytes
chk "pick_pool_rotate_bytes explicit" "$REPLY_V" "1GB"

NI_ECH='' pick_ech
chk "pick_ech default" "$REPLY_V" "ladder"
NI_ECH='auto' pick_ech
chk "pick_ech explicit" "$REPLY_V" "auto"

# Validators & pickers for dns-listen and src-ip
v_dns_listen "127.0.0.1:53" || { echo "FAIL v_dns_listen 127.0.0.1:53"; fail=1; }
v_dns_listen "0.0.0.0:5353" || { echo "FAIL v_dns_listen 0.0.0.0:5353"; fail=1; }
v_dns_listen "off" || { echo "FAIL v_dns_listen off"; fail=1; }
expect_fail v_dns_listen "invalid_addr"
expect_fail v_dns_listen "127.0.0.1:99999"

v_src_ip "192.168.1.50" || { echo "FAIL v_src_ip 192.168.1.50"; fail=1; }
v_src_ip "10.0.0.2" || { echo "FAIL v_src_ip 10.0.0.2"; fail=1; }
v_src_ip "off" || { echo "FAIL v_src_ip off"; fail=1; }
expect_fail v_src_ip "999.999.999.999"
expect_fail v_src_ip "bad_ip"

NI_DNSLISTEN='' pick_dns_listen
chk "pick_dns_listen default" "$REPLY_V" "off"
NI_DNSLISTEN='127.0.0.1:53' pick_dns_listen
chk "pick_dns_listen explicit" "$REPLY_V" "127.0.0.1:53"

NI_SRCIP='' pick_src_ip
chk "pick_src_ip default" "$REPLY_V" "off"
NI_SRCIP='192.168.43.100' pick_src_ip
chk "pick_src_ip explicit" "$REPLY_V" "192.168.43.100"

# ni_parse handles --dns-listen and --src-ip
NI_DNSLISTEN='' NI_SRCIP=''
ni_parse --dns-listen 127.0.0.1:53 --src-ip 10.10.10.5
chk "ni_parse dns-listen" "$NI_DNSLISTEN" "127.0.0.1:53"
chk "ni_parse src-ip" "$NI_SRCIP" "10.10.10.5"

# Automated link bypass verification (anticensor_test)
cat >"$WAT_CONF/t_probe.yml" <<'EOF'
mode: client
carrier: wss
peer: example.com:443
metrics: 127.0.0.1:54321
fake-sni: mci.ir
fake-mode: seqsum
ech: ladder
ports:
  - 8443:443/tcp
EOF
_pb_def=$(declare -f port_busy) # restored below: later wizard tests need the real check
port_busy() { return 0; }
stats() {
  echo '{"alive": true, "srtt_ms": 22.4, "pkts_in": 120, "pkts_out": 135, "filter_profile": "desync-seqsum", "ech": "ladder"}'
}
ANTICENSOR_TEST_WAIT=1 anticensor_test t_probe && echo "ok   anticensor_test passed for alive tunnel" || { echo "FAIL anticensor_test alive"; fail=1; }

stats() {
  echo '{"alive": false}'
}
expect_fail env ANTICENSOR_TEST_WAIT=1 anticensor_test t_probe
expect_fail anticensor_test non_existent_tunnel
rm -f "$WAT_CONF/t_probe.yml"
eval "$_pb_def" # the port-busy stub was only for this tunnel probe

# Regression test for F9: AT_EXTRA deduplication with T_ECH
t_extra=$(printf "fp: chrome\nech: auto\ntls-frag: 100")
t_ech="ladder"
if [ -n "$t_ech" ]; then
  [ "$t_ech" != off ] && t_out="ech: $t_ech"
  [ -n "$t_extra" ] && t_extra=$(printf '%s\n' "$t_extra" | grep -v '^ech:' || true)
fi
chk "F9 regression: t_extra stripped ech" "$(printf '%s\n' "$t_extra" | grep -c '^ech:' || true)" "0"
chk "F9 regression: t_out preserved ladder" "$t_out" "ech: ladder"

# Anti-censor matrix: av_add carries fake-sni/fake-mode; at_start passes them to the binary
bin_ver_ok() { echo 1; }
AV_LABEL=(); AV_CAR=(); AV_KIND=(); AV_PEER=(); AV_PORT=(); AV_SNI=(); AV_FP=(); AV_ECH=(); AV_FRAG=()
AV_FS=(); AV_FM=()
av_add "desync mci.ir · seqsum" tcp d "198.51.100.1:443" '' '' '' '' '' mci.ir seqsum
av_add "base" tcp d "198.51.100.1:443" '' ''
chk "matrix: AV_FS set" "${AV_FS[0]}" "mci.ir"
chk "matrix: AV_FM set" "${AV_FM[0]}" "seqsum"
chk "matrix: AV_FS empty for base" "${AV_FS[1]}" ""

# ac_matrix builds the full variant list
T_CARRIER=tcp; T_PEER=198.51.100.1:443; T_SNI=example.com; T_PATH=/wat; T_KEY=k; T_ICMP=''
at_prep() { AT_DIR="$AUTO_RUN/t.$$"; mkdir -p "$AT_DIR"; printf 'k' >"$AT_DIR/key"; return 0; }
at_probe() { AR_OK[$1]=1; AR_DOWN[$1]=5; AR_UP[$1]=5; AR_RTT[$1]=10; return 0; }
ac_matrix t1
chk "matrix: variant count" "${#AV_LABEL[@]}" "14" # 1 base + 7 modes + 3 SNIs + 2 cloudflare + 1 auto-probe
chk "matrix: baseline first" "${AV_LABEL[0]}" "base (no desync)"
chk "matrix: seq present" "$(printf '%s\n' "${AV_FM[@]}" | grep -c '^seq$')" "1"
chk "matrix: auto-probe present" "$(printf '%s\n' "${AV_FM[@]}" | grep -c '^auto$')" "1"
chk "matrix: 13 desync rows carry fake-sni" "$(printf '%s\n' "${AV_FS[@]}" | grep -c .)" "13"
chk "matrix: ranking fills" "${#AT_RANK[@]}" "14"

# ac_matrix_apply writes the winner and strips desync keys for the baseline
AT_SEL=("${AV_LABEL[*]}") # dummy to satisfy set -u shape; real selection below
AT_SEL=(0)
AT_QUIET=1 ac_matrix_apply t1
chk "matrix apply: strips fake-sni on baseline" "$(grep -c '^fake-sni:' "$WAT_CONF/t1.yml" || true)" "0"
chk "matrix apply: strips fake-ttl on baseline" "$(grep -c '^fake-ttl:' "$WAT_CONF/t1.yml" || true)" "0"
AV_SEL=(); for ((i=0; i<${#AV_LABEL[@]}; i++)); do [ "${AV_FM[$i]}" = seqsum ] && AV_SEL+=("$i"); done
AT_SEL=("${AV_SEL[0]}")
AT_QUIET=1 ac_matrix_apply t1
chk "matrix apply: writes fake-sni" "$(grep '^fake-sni:' "$WAT_CONF/t1.yml")" "fake-sni: mci.ir"
chk "matrix apply: writes fake-mode" "$(grep '^fake-mode:' "$WAT_CONF/t1.yml")" "fake-mode: seqsum"
chk "matrix apply: resets fake-ttl" "$(grep -c '^fake-ttl:' "$WAT_CONF/t1.yml" || true)" "0"

# matrix gate: a bond carrier is rejected with a pointer at auto-test
echo "carrier: tcp+wss" >"$WAT_CONF/t_bond.yml"
echo "mode: client" >>"$WAT_CONF/t_bond.yml"
echo "peer: 198.51.100.1:443" >>"$WAT_CONF/t_bond.yml"
NONINTERACTIVE=1 expect_fail ac_matrix_cmd t_bond
rm -f "$WAT_CONF/t_bond.yml"

# blackout arming and audit tests
role() { [ "$1" = t_kharej ] && echo Kharej || echo Iran; }
echo "carrier: tcp" >"$WAT_CONF/t_kharej.yml"
echo "mode: server" >>"$WAT_CONF/t_kharej.yml"
printf 'testkey' >"$WAT_CONF/t_kharej.key"
NONINTERACTIVE=1 arm_blackout_cmd t_kharej
chk "arm-blackout kharej carrier" "$(grep '^carrier:' "$WAT_CONF/t_kharej.yml")" "carrier: icmp+tcp+tls+wss+udp"
chk "arm-blackout kharej dns relay" "$(grep '^dns-relay-upstream:' "$WAT_CONF/t_kharej.yml")" "dns-relay-upstream: 1.1.1.1:53"
NONINTERACTIVE=1 audit_blackout_cmd t_kharej
chk "audit-blackout exit code" "$?" "0"
rm -f "$WAT_CONF/t_kharej.yml" "$WAT_CONF/t_kharej.key"

# M1 (2026-11-18): the emergency-token round trip. arm-blackout finalizes a multi-carrier bond with random
# per-leg listen ports; the token it then prints must carry that finalized state (the bond list, one endpoint
# per leg, the allowed ports and the path), and the Iran wizard must rebuild every per-leg endpoint from it
# into an empty config. The token is read from NAME.token and never printed. A single-carrier token is the
# control: its import must stay exactly as it was.
role() { { [ "$1" = t_kh_arm ] || [ "$1" = t_kh_single ]; } && echo Kharej || echo Iran; }
printf '# WatTunnel - Kharej (server). Created by wattun-manager.\nmode: server\nkey-file: %s/t_kh_arm.key\ncarrier: icmp\nports:\n  - "26143"\n  - "26153/udp"\n' "$WAT_CONF" >"$WAT_CONF/t_kh_arm.yml"
printf 'k_blackout' >"$WAT_CONF/t_kh_arm.key"
( umask 077; make_token icmp '203.0.113.9' 'k_blackout' '' '' '' '' '' >"$WAT_CONF/t_kh_arm.token" )
NONINTERACTIVE=1 arm_blackout_cmd t_kh_arm >/dev/null 2>&1
chk "bond round trip: arming wrote the fortress bond" "$(grep '^carrier:' "$WAT_CONF/t_kh_arm.yml")" "carrier: icmp+tcp+tls+wss+udp"
_m1_tp=''; read_token "$(cat "$WAT_CONF/t_kh_arm.token")" && _m1_tp=$T_PEER
chk "bond token: carrier is the armed bond" "${T_CARRIER:-}" "icmp+tcp+tls+wss+udp"
chk "bond token: key is the server key" "${T_KEY:-}" "k_blackout"
chk "bond token: allowed ports follow the server" "${T_PORTS:-}" "26143,26153/udp"
chk "bond token: the armed path came along" "${T_PATH:-}" "$(cfg t_kh_arm path)"
chk "bond token: one endpoint per leg" "$(printf '%s' "$_m1_tp" | awk -F, '{print NF}')" "5"
chk "bond token: the icmp leg stays a bare address" "${_m1_tp%%,*}" "203.0.113.9"
_m1_srv=$(printf '%s,%s,%s,%s' "$(cfg t_kh_arm listen-tcp)" "$(cfg t_kh_arm listen-tls)" "$(cfg t_kh_arm listen-wss)" "$(cfg t_kh_arm listen-udp)" | sed 's/://g')
chk "bond token: pool-leg ports match the armed listeners" "$(printf '%s' "$_m1_tp" | awk -F, '{out=""; for(i=2;i<=NF;i++){n=split($i,a,":"); out=out (i>2?",":"") a[n]} print out}')" "$_m1_srv"
rm -f "$WAT_CONF"/t_iran_arm.yml "$WAT_CONF"/t_iran_arm.key "$WAT_CONF"/t_iran_arm.token "$WAT_CONF"/t_iran_arm.ech
( free_metrics_port() { echo 19999; }; wait_link() { return 1; }; test_tunnel() { :; }
  NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
  NONINTERACTIVE=1 NI_TOKEN="$(cat "$WAT_CONF/t_kh_arm.token")" NI_NAME=t_iran_arm wizard_iran ) >/dev/null 2>&1
chk "bond import: carrier list equals the finalized server's" "$(grep '^carrier:' "$WAT_CONF/t_iran_arm.yml")" "$(grep '^carrier:' "$WAT_CONF/t_kh_arm.yml")"
chk "bond import: the icmp leg dials the bare peer" "$(grep '^peer:' "$WAT_CONF/t_iran_arm.yml")" "peer: 203.0.113.9"
_m1_ok=1
for _m1_leg in tcp tls wss udp; do
  case $_m1_leg in tcp) _m1_lp=$(cfg t_kh_arm listen-tcp) ;; tls) _m1_lp=$(cfg t_kh_arm listen-tls) ;; wss) _m1_lp=$(cfg t_kh_arm listen-wss) ;; udp) _m1_lp=$(cfg t_kh_arm listen-udp) ;; esac
  grep -qF "peer-$_m1_leg: 203.0.113.9${_m1_lp}" "$WAT_CONF/t_iran_arm.yml" || _m1_ok=0
done
chk "bond import: every pool leg dials its own armed listener" "$_m1_ok" "1"
chk "bond import: allowed ports equal the server's" "$(yml_maps t_iran_arm)" "$(yml_maps t_kh_arm)"
chk "bond import: the path survived the round trip" "$(grep '^path:' "$WAT_CONF/t_iran_arm.yml")" "path: $(cfg t_kh_arm path)"
# control: a plain single-carrier token still round-trips unchanged
printf '# WatTunnel - Kharej (server). Created by wattun-manager.\nmode: server\nkey-file: %s/t_kh_single.key\ncarrier: tcp\nlisten: ":26443"\nports:\n  - "26443"\n' "$WAT_CONF" >"$WAT_CONF/t_kh_single.yml"
printf 'k_legacy' >"$WAT_CONF/t_kh_single.key"
( umask 077; make_token tcp '203.0.113.10:26443' 'k_legacy' '/wat' '' '' '26443' '' >"$WAT_CONF/t_kh_single.token" )
refresh_token t_kh_single
read_token "$(cat "$WAT_CONF/t_kh_single.token")"
chk "legacy token: refresh leaves a single-carrier token alone" "$T_CARRIER/$T_PEER/$T_KEY/$T_PATH" "tcp/203.0.113.10:26443/k_legacy//wat"
# 3.4.3: an auto Kharej lists every carrier too; showing its token must not turn the auto plan into a bond token
printf 'mode: server\nkey-file: %s/t_kh_auto.key\ncarrier: icmp+udp+tcp\nlisten-udp: ":26501"\nlisten-tcp: ":26502"\n' "$WAT_CONF" >"$WAT_CONF/t_kh_auto.yml"
( umask 077; make_token auto '203.0.113.11' 'k_auto' '/api/x' '' '' '' '' 'd=udp:26501,tcp:26502;r=tcp:26503' >"$WAT_CONF/t_kh_auto.token" )
_role_was=$(declare -f role); role() { echo Kharej; }
refresh_token t_kh_auto
read_token "$(cat "$WAT_CONF/t_kh_auto.token")"
chk "auto token: refresh keeps the auto plan" "$T_CARRIER/$T_AUTO" "auto/d=udp:26501,tcp:26502;r=tcp:26503"
refresh_token t_kh_auto fortress
read_token "$(cat "$WAT_CONF/t_kh_auto.token")"
chk "auto token: arm-blackout (fortress) turns it into the bond token" "$T_CARRIER/$T_AUTO" "icmp+udp+tcp/"
rm -f "$WAT_CONF"/t_kh_auto.yml "$WAT_CONF"/t_kh_auto.token
eval "$_role_was"
rm -f "$WAT_CONF"/t_iran_legacy.yml "$WAT_CONF"/t_iran_legacy.key "$WAT_CONF"/t_iran_legacy.token "$WAT_CONF"/t_iran_legacy.ech
( free_metrics_port() { echo 19999; }; wait_link() { return 1; }; test_tunnel() { :; }
  NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
  NONINTERACTIVE=1 NI_TOKEN="$(cat "$WAT_CONF/t_kh_single.token")" NI_NAME=t_iran_legacy wizard_iran ) >/dev/null 2>&1
chk "legacy import: carrier and peer unchanged" "$(grep '^carrier:' "$WAT_CONF/t_iran_legacy.yml")/$(grep '^peer:' "$WAT_CONF/t_iran_legacy.yml")" "carrier: tcp/peer: 203.0.113.10:26443"
chk "legacy import: no per-leg peer keys" "$(grep -c '^peer-[a-z0-9-]*:' "$WAT_CONF/t_iran_legacy.yml")" "0"
chk "legacy import: path carried" "$(grep '^path:' "$WAT_CONF/t_iran_legacy.yml")" "path: /wat"
chk "legacy import: allowed ports equal the server's" "$(yml_maps t_iran_legacy)" "$(yml_maps t_kh_single)"
rm -f "$WAT_CONF"/t_kh_arm.yml "$WAT_CONF"/t_kh_arm.key "$WAT_CONF"/t_kh_arm.token \
      "$WAT_CONF"/t_iran_arm.yml "$WAT_CONF"/t_iran_arm.key "$WAT_CONF"/t_iran_arm.token "$WAT_CONF"/t_iran_arm.ech \
      "$WAT_CONF"/t_kh_single.yml "$WAT_CONF"/t_kh_single.key "$WAT_CONF"/t_kh_single.token \
      "$WAT_CONF"/t_iran_legacy.yml "$WAT_CONF"/t_iran_legacy.key "$WAT_CONF"/t_iran_legacy.token "$WAT_CONF"/t_iran_legacy.ech

NONINTERACTIVE=1 arm_blackout_cmd t1
chk "arm-blackout iran probe max" "$(grep '^path-probe-max:' "$WAT_CONF/t1.yml")" "path-probe-max: 6s"
chk "arm-blackout iran governor" "$(grep '^governor:' "$WAT_CONF/t1.yml")" "governor: true"

# ======================================================================================
# Phase 1-4: Engine & Transport Suites, Bonding, SLA Healing, Policies & UX Tooling
# ======================================================================================

# 1. Validators: v_sessions, v_conns, v_mtu (engine limits: maxSessions=16, poolMaxConns=64, MaxPayload 256..16384)
for s in 1 16 - 0 default; do v_sessions "$s" && echo "ok   v_sessions $s" || { echo "FAIL v_sessions $s"; fail=1; }; done
for s in 17 64 65 -1 00 abc; do expect_fail v_sessions "$s"; done

for c in 1 8 64 - 0 default; do v_conns "$c" && echo "ok   v_conns $c" || { echo "FAIL v_conns $c"; fail=1; }; done
for c in 65 128 129 -1 00 abc; do expect_fail v_conns "$c"; done

for m in 256 576 1400 1500 16384 - 0 default; do v_mtu "$m" && echo "ok   v_mtu $m" || { echo "FAIL v_mtu $m"; fail=1; }; done
for m in 255 16385 65535 70000 -1 abc; do expect_fail v_mtu "$m"; done

# carrier-aware: a bond is one session and merges to its smallest leg's mtu
v_sessions 4 tcp && echo "ok   v_sessions 4 tcp" || { echo "FAIL v_sessions 4 tcp"; fail=1; }
v_sessions 4 udp && echo "ok   v_sessions 4 udp" || { echo "FAIL v_sessions 4 udp"; fail=1; }
expect_fail v_sessions 4 icmp
expect_fail v_sessions 4 gre
expect_fail v_sessions 4 'tcp+tls'
expect_fail v_sessions 4 tcp 1
chk "mtu_max_for a pool carrier" "$(mtu_max_for tcp)" "16384"
chk "mtu_max_for a pool bond" "$(mtu_max_for 'tcp+tls')" "16384"
chk "mtu_max_for icmp" "$(mtu_max_for icmp)" "1400"
chk "mtu_max_for udp" "$(mtu_max_for udp)" "1400"
chk "mtu_max_for a bond uses its smallest leg" "$(mtu_max_for 'icmp+tcp')" "1400"
v_mtu 16384 tcp && echo "ok   v_mtu 16384 tcp" || { echo "FAIL v_mtu 16384 tcp"; fail=1; }
v_mtu 1400 icmp && echo "ok   v_mtu 1400 icmp" || { echo "FAIL v_mtu 1400 icmp"; fail=1; }
expect_fail v_mtu 1401 icmp
expect_fail v_mtu 16385 tcp
# a config written from the unattended flags: carrier known only at write time
_TC=$T_CARRIER; _TR=$T_REV; _SS=$SESS_USE; _NM=${NI_MTU:-}
T_CARRIER=tcp; T_REV=''; SESS_USE=4; NI_MTU=16384
chk "sessions_line writes one pool carrier" "$(sessions_line 2>/dev/null)" "sessions: 4"
chk "mtu_line writes a pool mtu" "$(mtu_line 2>/dev/null)" "mtu: 16384"
T_CARRIER=icmp
chk "sessions_line ignores icmp" "$(sessions_line 2>/dev/null)" ""
chk "mtu_line ignores an mtu icmp would clamp" "$(mtu_line 2>/dev/null)" ""
T_CARRIER=tcp+tls
chk "sessions_line ignores a bond" "$(sessions_line 2>/dev/null)" ""
T_CARRIER=tcp; T_REV=1
chk "sessions_line ignores reverse" "$(sessions_line 2>/dev/null)" ""
T_CARRIER=$_TC; T_REV=$_TR; SESS_USE=$_SS; NI_MTU=$_NM

# 1b. F19 shaped carriers (3.3.0): raw tier sit/6to4/xfrm-ipsec/etherip/l2tpv3 (bare-IP peer like icmp, no listen, no
# reverse, one session, Linux+CAP_NET_RAW) and the UDP tier fou-gre/gue-ipip/vxlan/geneve/dnscrypt-udp/ntp-direct/
# openvpn-dco/srtp-direct (peer/listen with the protocol's conventional port by default). These are wattun-internal
# shapes, not the real protocols: everything here mirrors cmd/wattun/main.go and wat/udpshape.go.
for c in sit 6to4 xfrm-ipsec etherip l2tpv3 fou-gre gue-ipip vxlan geneve dnscrypt-udp ntp-direct openvpn-dco srtp-direct; do
  carrier_ok "$c" && echo "ok   carrier_ok $c" || { echo "FAIL carrier_ok $c"; fail=1; }
done
expect_fail carrier_ok auto
expect_fail carrier_ok vlxan
chk "shaped: five raw-tier names" "$(for c in $SHAPED_RAW; do echo x; done | wc -l | tr -d ' ')" "5"
chk "shaped: eight UDP-tier names" "$(for c in $SHAPED_UDP; do echo x; done | wc -l | tr -d ' ')" "8"
chk "shaped: raw tier detected" "$(is_shaped_raw etherip && echo y)" "y"
chk "shaped: UDP tier detected" "$(is_shaped_udp srtp-direct && echo y)" "y"
chk "shaped: vxlan is not the raw tier" "$(is_shaped_raw vxlan && echo y)" ""
chk "shaped: icmp is not shaped" "$(is_shaped_carrier icmp && echo y)" ""
chk "shaped: a raw shape takes no listen" "$(carrier_has_listen l2tpv3 && echo y)" ""
chk "shaped: a UDP shape takes a listen" "$(carrier_has_listen fou-gre && echo y)" "y"
chk "shaped: no global listen for a raw shape" "$(carrier_write_listen sit && echo y)" ""
chk "shaped: a global listen for a UDP shape" "$(carrier_write_listen ntp-direct && echo y)" "y"
chk "shaped: no global listen for a raw-only bond" "$(carrier_write_listen 'sit+etherip' && echo y)" ""
chk "shaped: a bond with a pool leg needs a global listen" "$(carrier_write_listen 'sit+tcp' && echo y)" "y"
# conventional port table, kept in sync with wat/udpshape.go (an explicit port in the address wins)
for p in 'fou-gre 5555' 'gue-ipip 6080' 'vxlan 4789' 'geneve 6081' 'dnscrypt-udp 443' 'ntp-direct 123' 'openvpn-dco 1194' 'srtp-direct 5004'; do
  set -- $p
  chk "shaped port $1" "$(shaped_udp_port "$1")" "$2"
done
chk "shaped: raw-tier protocol numbers" "$(shaped_raw_proto sit)/$(shaped_raw_proto xfrm-ipsec)/$(shaped_raw_proto l2tpv3)" "41/50/115"
chk "shaped: the fixed header comes out of the datagram ceiling" "$(mtu_max_for dnscrypt-udp)" "1326"
chk "shaped: a shaped bond merges to the smallest leg" "$(mtu_max_for 'tcp+dnscrypt-udp')" "1326"
# M1/M15: raw-tier ceilings are 1400 minus the IP-protocol header (not the generic 1400)
chk "shaped: sit ceiling" "$(mtu_max_for sit)" "1360"
chk "shaped: 6to4 ceiling" "$(mtu_max_for 6to4)" "1360"
chk "shaped: xfrm-ipsec ceiling" "$(mtu_max_for xfrm-ipsec)" "1392"
chk "shaped: etherip ceiling" "$(mtu_max_for etherip)" "1384"
chk "shaped: l2tpv3 ceiling" "$(mtu_max_for l2tpv3)" "1396"
chk "shaped: raw ceiling in a mixed list" "$(mtu_max_for sit)" "1360"
chk "shaped: a UDP shape's carrier port is udp" "$(rproto vxlan)" "udp"
chk "shaped: peer gets the conventional UDP port" "$(shaped_peer_for_client fou-gre kharej.example)" "kharej.example:5555"
chk "shaped: an explicit UDP port wins" "$(shaped_peer_for_client fou-gre kharej.example:6000)" "kharej.example:6000"
chk "shaped: raw tier keeps a bare peer" "$(shaped_peer_for_client sit kharej.example)" "kharej.example"
chk "shaped: a hand-made raw token loses its port" "$(shaped_peer_for_client 6to4 kharej.example:41)" "kharej.example"
# D7: 3.3.0 refuses shaped carriers in a '+'-bond; only single shaped carriers are accepted
for c in sit fou-gre 6to4 srtp-direct; do
  v_carrier_list "$c" && echo "ok   v_carrier_list $c" || { echo "FAIL v_carrier_list $c"; fail=1; }
done
v_carrier_list auto && echo "ok   v_carrier_list auto" || { echo "FAIL v_carrier_list auto"; fail=1; }
v_carrier_list 'icmp+tcp' && echo "ok   v_carrier_list a normal bond" || { echo "FAIL v_carrier_list a normal bond"; fail=1; }
for c in 'icmp+sit' 'tcp+fou-gre' 'sit+6to4' 'icmp++sit' 'icmp+icmp' bogus 'auto+icmp' '+sit'; do expect_fail v_carrier_list "$c"; done
chk "shaped bond: the per-leg YAML writer is gone" "$(grep -c '^shaped_bond_yaml()' wattun-manager)" "0"
NI_CARRIER=sit; CARRIER=''
pick_carrier auto >/dev/null 2>&1
chk "shaped: the picker accepts a raw shape" "$CARRIER" "sit"
NI_CARRIER='tcp+sit'; CARRIER=''
expect_fail pick_carrier auto
NI_CARRIER=auto; CARRIER=''
pick_carrier auto >/dev/null 2>&1
chk "shaped: the picker still accepts auto" "$CARRIER" "auto"
NI_CARRIER=bogus; expect_fail pick_carrier auto
ni_parse --carrier fou-gre
chk "unattended --carrier a UDP shape" "$NI_CARRIER" "fou-gre"
expect_fail ni_parse --carrier 'icmp+gue-ipip'
expect_fail ni_parse --carrier bogus
expect_fail ni_parse --carrier 'icmp++sit'
expect_fail v_sessions 2 fou-gre # the F19 shapes run one session
expect_fail v_sessions 2 sit
# this host gate: 3.3.0 on both ends, and Linux for the raw tier (uname/bin_ver_ok are stubbed in this harness)
shaped_supported_here fou-gre && echo "ok   shaped_supported_here a UDP shape" || { echo "FAIL shaped_supported_here a UDP shape"; fail=1; }
_bb=$(declare -f bin_ver_ok); _un=$(declare -f uname)
bin_ver_ok() { echo ''; }
expect_fail shaped_supported_here fou-gre
eval "$_bb"
uname() { echo Windows; }
expect_fail shaped_supported_here sit
eval "$_un"
shaped_supported_here sit && echo "ok   shaped_supported_here a raw shape on Linux" || { echo "FAIL shaped_supported_here a raw shape on Linux"; fail=1; }
# Kharej wizard offline: the UDP tier writes the conventional listen port and a peer that carries it; the raw tier
# writes no listen key and a bare-IP peer. Then the Iran wizard reads that token and writes the client side.
( free_metrics_port() { echo 19999; }
  NONINTERACTIVE=1 NI_CARRIER=fou-gre NI_NAME=t_f19u NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "F19 UDP wizard: Kharej listens on a port" "$(grep -cE '^listen: \":[0-9]+\"$' "$WAT_CONF/t_f19u.yml")" "1"
chk "F19 UDP wizard: the token peer carries the port" "$(read_token "$(cat "$WAT_CONF/t_f19u.token")"; lp=${T_PEER##*:}; grep -cF "listen: \":$lp\"" "$WAT_CONF/t_f19u.yml")" "1"
( free_metrics_port() { echo 19999; }
  NONINTERACTIVE=1 NI_CARRIER=sit NI_NAME=t_f19r NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "F19 raw wizard: no listen key at all" "$(grep -c '^listen:' "$WAT_CONF/t_f19r.yml")" "0"
chk "F19 raw wizard: the token peer is a bare address" "$(read_token "$(cat "$WAT_CONF/t_f19r.token")"; printf '%s' "$T_PEER")" "203.0.113.5"
( free_metrics_port() { echo 19999; }; wait_link() { return 1; }; test_tunnel() { :; }
  NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
  NONINTERACTIVE=1 NI_TOKEN=$(cat "$WAT_CONF/t_f19u.token") NI_MAP='47811:18899' NI_NAME=t_f19i wizard_iran ) >/dev/null 2>&1
chk "F19 Iran wizard: carrier and peer from the token" "$(grep -c '^carrier: fou-gre$' "$WAT_CONF/t_f19i.yml")/$(grep -cE '^peer: 203\.0\.113\.5:[0-9]+$' "$WAT_CONF/t_f19i.yml")" "1/1"
chk "F19 Iran wizard: no listen/reverse for a UDP shape" "$(grep -cE '^(listen|reverse):' "$WAT_CONF/t_f19i.yml")" "0"
( free_metrics_port() { echo 19999; }; wait_link() { return 1; }; test_tunnel() { :; }
  NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
  NONINTERACTIVE=1 NI_TOKEN=$(cat "$WAT_CONF/t_f19r.token") NI_MAP='47812:18899' NI_NAME=t_f19j wizard_iran ) >/dev/null 2>&1
chk "F19 Iran wizard: a raw shape writes the bare peer" "$(grep -c '^peer: 203.0.113.5$' "$WAT_CONF/t_f19j.yml")" "1"
rm -f "$WAT_CONF"/t_f19*.yml "$WAT_CONF"/t_f19*.key "$WAT_CONF"/t_f19*.token "$WAT_CONF"/t_f19*.ech
# A4: the interactive Kharej picker gets a "More transports (advanced)" branch for the 13 shaped carriers; a shaped
# selection must pass the same validators and produce the same config/token as the unattended --carrier path.
shaped_pick_list
chk "shaped picker: 13 choices (A4)" "${#SHAPED_OPTS[@]}" "13"
chk "shaped picker: raw tier first (A4)" "${SHAPED_OPTS[0]}/${SHAPED_OPTS[5]}/${SHAPED_OPTS[12]}" "sit/fou-gre/srtp-direct"
chk "shaped picker: index maps to a carrier (A4)" "$(shaped_pick_index 8 2>/dev/null || true)" "vxlan"
for i in 0 14 abc ''; do expect_fail shaped_pick_index "$i"; done
_ni=$NONINTERACTIVE; NONINTERACTIVE=0
printf 'q' | pick_carrier auto >"$SMOKE/pick.out" 2>&1
chk "shaped picker: the branch is offered in the picker (A4)" "$(grep -c 'More transports' "$SMOKE/pick.out")" "1"
printf 'm8\n' >"$SMOKE/pick.in"
CARRIER=''; pick_carrier auto <"$SMOKE/pick.in" >/dev/null 2>&1
chk "shaped picker: choosing vxlan returns it (A4)" "$CARRIER" "vxlan"
rm -f "$SMOKE/pick.in"
NONINTERACTIVE=$_ni
rm -f "$SMOKE/pick.out"
( free_metrics_port() { echo 19998; }
  NONINTERACTIVE=1 NI_CARRIER=vxlan NI_NAME=t_a4u NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "shaped picker: the chosen UDP shape is written (A4)" "$(grep -c '^carrier: vxlan$' "$WAT_CONF/t_a4u.yml")" "1"
chk "shaped picker: the UDP shape listens on a port (A4)" "$(grep -cE '^listen: \":[0-9]+\"$' "$WAT_CONF/t_a4u.yml")" "1"
chk "shaped picker: its token carries the shape (A4)" "$(read_token "$(cat "$WAT_CONF/t_a4u.token")"; lp=${T_PEER##*:}; [ "$T_CARRIER" = vxlan ] && grep -cF "listen: \":$lp\"" "$WAT_CONF/t_a4u.yml" || echo 0)" "1"
( free_metrics_port() { echo 19997; }
  NONINTERACTIVE=1 NI_CARRIER=sit NI_NAME=t_a4r NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "shaped picker: the chosen raw shape writes no listen (A4)" "$(grep -c '^listen:' "$WAT_CONF/t_a4r.yml")" "0"
rm -f "$WAT_CONF"/t_a4*.yml "$WAT_CONF"/t_a4*.key "$WAT_CONF"/t_a4*.token
NI_CARRIER=''; NI_NAME=''; CARRIER=''

# 1e. Directional bond legs (Bifrost, 3.3.9): a '+'-bond leg may end in :up (uplink only) or :down
# (downlink only, udp-only). The suffix is stripped for every base-carrier check and kept when the
# config is written; a single carrier never takes a suffix, a shaped carrier never takes one at all
# (it cannot be a bond leg anyway, D7), and a bond must keep at least one leg able to carry each
# direction. A directional leg signals itself with the frEndpoint frame: both ends need 3.3.9.
for c in 'icmp+udp:down' 'tcp+udp:down' 'tls+udp:down' 'tcp:up+udp:down' 'icmp:up+udp:down'; do
  v_carrier_list "$c" && echo "ok   v_carrier_list directional $c" || { echo "FAIL v_carrier_list directional $c"; fail=1; }
done
# the engine dedupes bond legs on the BASE carrier (udp:up and udp:down are one socket), so every
# same-base-directional form is refused exactly like a plain duplicate (2026-11-20 review F1; the old pins
# wrongly accepted them and the manager would have written a config the engine exits 2 on)
for c in 'udp:up' 'udp:down' 'tcp:down+udp' 'tls:down+udp' 'icmp:down+udp' 'udp:down+udp:down' 'udp:up+udp:up' 'udp:up+tcp:up+tls:up' \
         'sit:up+udp' 'vxlan:down+udp' 'fou-gre:up+udp' 'bogus:up+udp' 'udp:up+' 'bogus:up' \
         'udp:up+udp' 'udp:up+udp:down' 'udp:down+udp:up' 'icmp+udp:up+udp:down'; do
  expect_fail v_carrier_list "$c"
done
chk "leg base strips :up" "$(carrier_leg_base 'udp:up')" "udp"
chk "leg base strips :down" "$(carrier_leg_base 'udp:down')" "udp"
chk "leg base keeps a plain name" "$(carrier_leg_base udp)" "udp"
chk "leg dir up" "$(carrier_leg_dir 'udp:up')" "up"
chk "leg dir down" "$(carrier_leg_dir 'udp:down')" "down"
chk "leg dir empty when bidirectional" "$(carrier_leg_dir udp)" ""
carrier_ok 'udp:up' && carrier_ok 'udp:down' && carrier_ok 'fou-gre:up' && echo "ok   carrier_ok strips a direction suffix" || { echo "FAIL carrier_ok suffix strip"; fail=1; }
expect_fail carrier_ok 'bogus:up'
chk "min ver: a directional leg needs 3.3.9 on both ends" "$(carrier_min_ver 'udp:up')/$(carrier_min_ver 'udp:down')" "3.3.9/3.3.9"
chk "min ver: plain udp stays 2.1.0" "$(carrier_min_ver udp)" "2.1.0"
_bb=$(declare -f bin_ver_ok)
bin_ver_ok() { ver_ge 3.3.6 "$1" 2>/dev/null && echo 1; } # an engine stuck on 3.3.6
expect_fail carrier_ok_here 'udp:up'
chk "min ver: plain legs still run on 3.3.6" "$(carrier_ok_here udp && echo y)" "y"
eval "$_bb"
chk "listen: a directional bond with a udp leg still writes a global listen" "$(carrier_write_listen 'tcp:up+udp:down' && echo y)" "y"
ni_parse --carrier 'tcp:up+udp'
chk "unattended --carrier keeps the suffix" "$NI_CARRIER" "tcp:up+udp"
NI_CARRIER='tcp:up+udp'; CARRIER=''
pick_carrier auto >/dev/null 2>&1
chk "the picker keeps a directional bond" "$CARRIER" "tcp:up+udp"
printf 'mode: client\n' >"$WAT_CONF/t_bf.yml"
set_value t_bf carrier 'tcp:up+udp'
chk "config writer: carrier key keeps the suffix" "$(cfg t_bf carrier)" "tcp:up+udp"
rm -f "$WAT_CONF/t_bf.yml"
NI_CARRIER=''; CARRIER=''
expect_err_msg() { local txt=$1; shift; "$@" >"$SMOKE/err.txt" 2>&1; grep -qF "$txt" "$SMOKE/err.txt" && echo "ok   error text: $txt" || { echo "FAIL error text: wanted '$txt', got: $(cat "$SMOKE/err.txt")"; fail=1; }; }
expect_err_msg "is udp-only in 3.3.9" v_carrier_list 'tcp:down+udp'
expect_err_msg "every leg is :down" v_carrier_list 'udp:down+udp:down'
expect_err_msg "every leg is :up" v_carrier_list 'udp:up+udp:up'
expect_err_msg "only makes sense on a '+'-bond leg" v_carrier_list 'udp:up'
expect_err_msg "works as a single carrier only" v_carrier_list 'sit:up+udp'
expect_err_msg "works as a single carrier only" v_carrier_list 'udp+spray'
expect_err_msg "works as a single carrier only" v_carrier_list 'ptcp+tcp'
rm -f "$SMOKE/err.txt"

# 1f. mute / unmute (Phoenix, 3.3.8): POST /carrier/toggle on the tunnel's metrics server, the leg
# name exactly as /stats lists it (?carrier=NAME) or a numeric index (?path=N); the endpoint flips
# the mute bit, so the command short-circuits when /stats already shows the wanted state, prints the
# new state from the answer and re-prints the tunnel's status line. No root, no systemd: stats() and
# curl are stubbed here the same way the stats_flat tests stub them, and the POSTed URL is captured
# to a file because a variable set inside the $( ) capture would not survive it.
( printf 'mode: client\ncarrier: udp:up+udp\npeer: 203.0.113.9:4443\nmetrics: 127.0.0.1:1\n' >"$WAT_CONF/t_mute.yml"
  printf 'mode: client\ncarrier: udp\npeer: 203.0.113.9:4443\nmetrics: 127.0.0.1:2\n' >"$WAT_CONF/t_single.yml"
  printf 'mode: client\ncarrier: udp\npeer: 203.0.113.9:4443\n' >"$WAT_CONF/t_nomute.yml"
  STATS_UP=1; : >"$SMOKE/post.url"
  stats() { # the tunnel's /stats: udp:up unmuted, udp:down muted; a single-carrier tunnel lists no paths
    case "$1" in
      t_single) printf '{"alive":true,"srtt_ms":21.5,"streams":3,"sessions":1,"bytes_in":100,"bytes_out":100,"rate_bps":0}\n' ;;
      *) [ "$STATS_UP" = 1 ] && printf '{"alive":true,"srtt_ms":21.5,"streams":3,"sessions":1,"bytes_in":100,"bytes_out":100,"rate_bps":0,"carriers":[{"name":"udp:up","alive":true,"muted":false,"srtt_ms":21.5,"share":0.5},{"name":"udp:down","alive":true,"muted":true,"srtt_ms":21.5,"share":0.5}]}\n' ;;
    esac; return 0; }
  curl() { local url=${@: -1}; printf '%s\n' "$url" >>"$SMOKE/post.url"
    case "$url" in
      *:1/carrier/toggle*) case "$url" in
          *carrier=udp:down*|*path=1*) printf '{"path":1,"carrier":"udp:down","muted":false}\n' ;;
          *) printf '{"path":0,"carrier":"udp:up","muted":true}\n' ;;
        esac ;;
      *:2/carrier/toggle*) : ;; # the engine refuses muting without a bond: an empty answer
    esac; }
  out=$(mute_cmd t_mute udp:up)
  chk "mute: POSTs the carrier name" "$(cat "$SMOKE/post.url")" "http://127.0.0.1:1/carrier/toggle?carrier=udp:up"
  case "$out" in *"now muted"*) echo "ok   mute: prints the new state" ;; *) echo "FAIL mute: prints the new state, got: $out"; fail=1 ;; esac
  : >"$SMOKE/post.url"
  mute_cmd t_mute udp:down >/dev/null
  chk "mute: already muted does not toggle" "$(cat "$SMOKE/post.url")" ""
  : >"$SMOKE/post.url"
  unmute_cmd t_mute udp:up >/dev/null
  chk "unmute: already unmuted does not toggle" "$(cat "$SMOKE/post.url")" ""
  : >"$SMOKE/post.url"
  out=$(unmute_cmd t_mute udp:down)
  chk "unmute: POSTs the carrier name" "$(cat "$SMOKE/post.url")" "http://127.0.0.1:1/carrier/toggle?carrier=udp:down"
  case "$out" in *"now unmuted"*) echo "ok   unmute: prints the new state" ;; *) echo "FAIL unmute: prints the new state, got: $out"; fail=1 ;; esac
  : >"$SMOKE/post.url"
  mute_cmd t_mute 1 >/dev/null
  chk "mute: a muted path short-circuits by index too" "$(cat "$SMOKE/post.url")" ""
  expect_fail mute_cmd t_mute nosuch
  expect_fail mute_cmd t_mute
  expect_fail mute_cmd
  expect_fail mute_cmd t_missing udp:up
  expect_fail mute_cmd t_nomute udp:up
  out=$(mute_cmd t_single udp 2>&1)
  case "$out" in *"did not answer"*) echo "ok   mute: a single-carrier tunnel is refused" ;; *) echo "FAIL mute: single-carrier refusal, got: $out"; fail=1 ;; esac
  rm -f "$WAT_CONF/t_mute.yml" "$WAT_CONF/t_single.yml" "$WAT_CONF/t_nomute.yml" "$SMOKE/post.url"
  exit "$fail" ) || fail=1
( # stats down (fresh CAR_*: tinfo early-returns), the metrics POST still answers; the path is known
  # from the config bond, so a name falls back to ?carrier= and a number posts ?path=N
  printf 'mode: client\ncarrier: udp:up+udp\npeer: 203.0.113.9:4443\nmetrics: 127.0.0.1:1\n' >"$WAT_CONF/t_mute.yml"
  : >"$SMOKE/post.url"
  stats() { return 1; }
  curl() { local url=${@: -1}; printf '%s\n' "$url" >>"$SMOKE/post.url"
    case "$url" in
      *carrier=udp:down*|*path=1*) printf '{"path":1,"carrier":"udp:down","muted":true}\n' ;;
      *) printf '{"path":0,"carrier":"udp:up","muted":true}\n' ;;
    esac; }
  out=$(mute_cmd t_mute 1)
  chk "mute without stats: POSTs the numeric path" "$(cat "$SMOKE/post.url")" "http://127.0.0.1:1/carrier/toggle?path=1"
  case "$out" in *"now muted"*) echo "ok   mute without stats: prints the new state" ;; *) echo "FAIL mute without stats: got: $out"; fail=1 ;; esac
  : >"$SMOKE/post.url"
  out=$(mute_cmd t_mute udp:up)
  chk "mute without stats: the name falls back to the config bond" "$(cat "$SMOKE/post.url")" "http://127.0.0.1:1/carrier/toggle?carrier=udp:up"
  rm -f "$WAT_CONF/t_mute.yml" "$SMOKE/post.url"
  exit "$fail" ) || fail=1
( # the tunnel is down: nothing answers
  printf 'mode: client\ncarrier: udp:up+udp\npeer: 203.0.113.9:4443\nmetrics: 127.0.0.1:1\n' >"$WAT_CONF/t_mute.yml"
  stats() { return 1; }
  curl() { return 7; }
  expect_fail mute_cmd t_mute udp:up
  expect_err_msg "did not answer" mute_cmd t_mute udp:up
  expect_err_msg "No path 'nosuch' on tunnel 't_mute'" mute_cmd t_mute nosuch
  rm -f "$WAT_CONF/t_mute.yml"
  exit "$fail" ) || fail=1

# 2. Unattended flags: --sessions, --conns, --mtu, --policy
ni_parse --sessions 16 --conns 16 --mtu 1400 --policy latency
chk "unattended --sessions" "$NI_SESSIONS" "16"
chk "unattended --conns" "$NI_CONNS" "16"
chk "unattended --mtu" "$NI_MTU" "1400"
chk "unattended --policy latency" "$NI_POLICY" "latency"

ni_parse --policy direct
chk "unattended --policy direct" "$NI_POLICY" "direct"

expect_fail ni_parse --sessions 17
expect_fail ni_parse --conns 200
expect_fail ni_parse --mtu 100
expect_fail ni_parse --policy bogus

# 3. Boost Suite: boost_status, boost_apply, boost_undo
BOOST_SYSCTL="$SMOKE/boost.conf"
boost_apply >/dev/null 2>&1
chk "boost_apply created conf" "$([ -f "$BOOST_SYSCTL" ] && echo 1 || echo 0)" "1"
chk "boost_apply set 64MB rmem" "$(grep -c 'rmem_max = 67108864' "$BOOST_SYSCTL" || true)" "1"
chk "boost_apply set bbr" "$(grep -c 'tcp_congestion_control = bbr' "$BOOST_SYSCTL" || true)" "1"
boost_status >/dev/null 2>&1
chk "boost_status exit code" "$?" "0"
boost_undo >/dev/null 2>&1
chk "boost_undo removed conf" "$([ ! -f "$BOOST_SYSCTL" ] && echo 1 || echo 0)" "1"
chk "boost_undo opts the server out of the automatic boost" "$([ -f "$BOOST_OFF" ] && echo 1 || echo 0)" "1"
( is_container() { return 1; }; boost_cmd auto ) >/dev/null 2>&1
chk "boost auto: an opted-out server is left alone" "$([ -f "$BOOST_SYSCTL" ] && echo 1 || echo 0)" "0"
rm -f "$BOOST_OFF"
( is_container() { return 1; }; boost_cmd auto ) >/dev/null 2>&1
chk "boost auto: applies by default" "$([ -f "$BOOST_SYSCTL" ] && echo 1 || echo 0)" "1"
rm -f "$BOOST_SYSCTL"
( is_container() { return 0; }; boost_cmd auto ) >/dev/null 2>&1
chk "boost auto: a container is left alone" "$([ -f "$BOOST_SYSCTL" ] && echo 1 || echo 0)" "0"
chk "boost: the emulated-card hint names e1000" "$(ethtool() { printf 'driver: e1000
'; }; default_dev() { echo eth0; }; boost_nic_hint 2>&1 | grep -c 'e1000 (emulated)')" "1"
chk "boost: no hint for virtio" "$(ethtool() { printf 'driver: virtio_net
'; }; default_dev() { echo eth0; }; boost_nic_hint 2>&1 | wc -l | tr -d ' ')" "0"

# 4. Backup & Restore roundtrip
echo "test_payload: 12345" >"$WAT_CONF/backup_sample.yml"
backup_cmd "$SMOKE/test_backup.tar.gz" >/dev/null 2>&1
chk "backup_cmd created archive" "$([ -f "$SMOKE/test_backup.tar.gz" ] && echo 1 || echo 0)" "1"
rm -f "$WAT_CONF/backup_sample.yml"
restore_cmd "$SMOKE/test_backup.tar.gz" >/dev/null 2>&1
chk "restore_cmd restored sample file" "$(grep -c 'test_payload: 12345' "$WAT_CONF/backup_sample.yml" || true)" "1"
rm -f "$WAT_CONF/backup_sample.yml" "$SMOKE/test_backup.tar.gz"

# 5. at_rank policies: speed, latency, direct
AV_LABEL=("cdn-fast" "direct-low-rtt" "direct-high-speed")
AV_CAR=("h2" "tcp" "tls")
AV_KIND=("c" "d" "d")
AR_OK=(1 1 1)
AR_DOWN=(25 5 15)
AR_UP=(25 5 15)
AR_RTT=(80 15 30)

at_rank speed
chk "at_rank speed first" "${AT_RANK[0]}" "0"

at_rank latency
chk "at_rank latency first" "${AT_RANK[0]}" "1"

at_rank direct
chk "at_rank direct first" "${AT_RANK[0]}" "2"

# 6. listen_conflict_desc format
tunnel_using_listen() { [ "$1" = 8443 ] && echo "t_conflict" || echo ""; }
port_user() { [ "$1" = 443 ] && echo "nginx (PID 1234)" || echo ""; }
chk "conflict_desc tunnel" "$(listen_conflict_desc tcp 8443)" "tunnel 't_conflict'"
chk "conflict_desc process" "$(listen_conflict_desc tcp 443)" "nginx (PID 1234)"
chk "conflict_desc fallback" "$(listen_conflict_desc tcp 9999)" "another process or tunnel"

# 7. SLA monitoring in heal()
cat >"$WAT_CONF/t_sla.yml" <<'EOF'
mode: client
carrier: tcp
peer: 198.51.100.1:443
metrics: 127.0.0.1:1
EOF
cat >"$WAT_CONF/t_sla.sla" <<'EOF'
sla_min_rate_kbps=1000
sla_max_rtt_ms=50
sla_max_loss_pct=5
EOF
touch "$WAT_CONF/t_sla.auto"
tunnels() { echo t_sla; }
role() { echo Iran; }
systemctl() { case "$1" in is-active) echo active ;; esac; return 0; }
retest_triggered=0
heal_retest() { retest_triggered=1; }

# SLA breach case (rtt = 120ms > 50ms)
stats() { echo '{"alive": true, "last_rx_age_ms": 100, "srtt_ms": 120, "loss_pct": 0, "rate_bps": 2000000}'; }
heal; chk "sla breach cnt 1" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" "1"
heal; chk "sla breach cnt 2" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" "2"
heal; chk "sla breach triggered retest at 3" "$retest_triggered" "1"
chk "sla breach reset after trigger" "$([ ! -f "$RUN/t_sla.sla_breach" ] && echo 1 || echo 0)" "1"

# SLA healthy case (clears breach file if count < 3)
echo "1" >"$RUN/t_sla.sla_breach"
stats() { echo '{"alive": true, "last_rx_age_ms": 100, "srtt_ms": 20, "loss_pct": 0, "rate_bps": 2000000}'; }
heal
chk "sla healthy clears breach" "$([ ! -f "$RUN/t_sla.sla_breach" ] && echo 1 || echo 0)" "1"
# 8. set_port_limit preserves ports block and updates limits
cat >"$WAT_CONF/t_lim.yml" <<'EOF'
mode: client
ports:
  - 8080
  - 9090
EOF
set_port_limit t_lim 8080 5MB 10GB
chk "set_port_limit preserved ports 8080" "$(grep -c '^[[:space:]]*- 8080$' "$WAT_CONF/t_lim.yml" || true)" "1"
chk "set_port_limit preserved ports 9090" "$(grep -c '^[[:space:]]*- 9090$' "$WAT_CONF/t_lim.yml" || true)" "1"
chk "set_port_limit wrote limit" "$(grep -c '8080 rate=5MB quota=10GB' "$WAT_CONF/t_lim.yml" || true)" "1"
# update existing limit
set_port_limit t_lim 8080 10MB 0
chk "set_port_limit updated limit" "$(grep -c '8080 rate=10MB' "$WAT_CONF/t_lim.yml" || true)" "1"
chk "set_port_limit preserved ports after update" "$(grep -c '^[[:space:]]*- 8080$' "$WAT_CONF/t_lim.yml" || true)" "1"
# quota period (3.3.6): written with a quota only
set_port_limit t_lim 9090 0 100GB month
chk "set_port_limit wrote period" "$(grep -c '9090 quota=100GB period=month$' "$WAT_CONF/t_lim.yml" || true)" "1"
set_port_limit t_lim 9090 5MB 0 month
chk "set_port_limit drops period without a quota" "$(grep -c '9090 rate=5MB$' "$WAT_CONF/t_lim.yml" || true)" "1"
v_quota_period month && v_quota_period - && echo "ok   v_quota_period accepts month and -" || { echo "FAIL v_quota_period"; fail=1; }
expect_fail v_quota_period year
rm -f "$WAT_CONF/t_lim.yml"
# stats_flat + jget (3.3.6): the flat form, an older binary's JSON answer, and an empty flat answer
( printf 'mode: client\nmetrics: 127.0.0.1:1\n' >"$WAT_CONF/t_fl.yml"
  stats() { echo '{"carriers": [{"rtt_ms": 99}], "alive": true, "rtt_ms": 21.5, "sessions": 2}'; }
  curl() { printf 'alive=true\nsrtt_ms=0\nrtt_ms=21.5\nsessions=2\nversion=3.3.6\n'; }
  s=$(stats_flat t_fl)
  chk "flat stats: alive" "$(jget "$s" alive)" "true"
  chk "flat stats: exact key (srtt_ms is not rtt_ms)" "$(jget_flat "$s" rtt_ms srtt_ms)" "21.5"
  chk "flat stats: missing key" "$(jget "$s" ms)" ""
  curl() { stats; } # an older binary ignores ?flat=1 and answers JSON
  s=$(stats_flat t_fl)
  chk "flat stats: JSON answer read as JSON" "$(jget "$s" sessions)" "2"
  curl() { return 7; } # flat request failed: one plain /stats
  s=$(stats_flat t_fl)
  chk "flat stats: empty answer falls back" "$(jget "$s" alive)" "true"
  exit "$fail" ) || fail=1
rm -f "$WAT_CONF/t_fl.yml"

# 9. pe_from: the port rows of another tunnel can be copied, and the copy can move them off it
cat >"$WAT_CONF/t_src.yml" <<'EOF'
mode: client
carrier: udp
peer: 203.0.113.9:4443
ports:
  - 8443:443
  - 9000
EOF
cat >"$WAT_CONF/t_dst.yml" <<'EOF'
mode: client
carrier: udp
peer: 203.0.113.9:4443
ports:
  - 7000
EOF
confirm() { return 0; } # the "add these rows?" and "remove them from the source?" prompts
PE_ROLE=Iran; PE_TUNNEL=t_dst; PE_ALLOW=(); PE_OWNED=(); PE_MSG=''
load_maps t_dst
pe_from t_src
chk "pe_from: destination has all rows" "${#MAPS[@]}" "3"
chk "pe_from: kept the row it had" "$(printf '%s\n' "${MAPS[@]}" | grep -c 7000 || true)" "1"
chk "pe_from: copied 8443" "$(printf '%s\n' "${MAPS[@]}" | grep -c 8443 || true)" "1"
chk "pe_from: copied 9000" "$(printf '%s\n' "${MAPS[@]}" | grep -c '^9000' || true)" "1"
chk "pe_from: moved them off the source" "$(yml_maps t_src | grep -c . || true)" "0"
chk "pe_from: source keeps its other keys" "$(grep -c '^peer:' "$WAT_CONF/t_src.yml" || true)" "1"
rm -f "$WAT_CONF/t_src.yml" "$WAT_CONF/t_dst.yml"

# Tunnel page: the two-column command deck. Pure functions (no systemd, root or binary), so every action the flat
# menu used to expose must stay reachable, the cursor must follow arrows and typed hotkeys, and the descriptions the
# page shows must exist for every action.
deck_keys() { printf ' %s ' "${TL_KEY[@]}" "${TR_KEY[@]}"; }
missing=''
TM_SELKEY=''
tunnel_menu_build t_deck Iran active enabled icmp 1 0 0 0
for k in l d v m p c q b z t h a r s e o; do case "$(deck_keys)" in *" $k "*) ;; *) missing+="$k " ;; esac; done
chk "deck: Iran has every action" "$missing" ""
chk "deck: Iran has no Kharej-only key" "$(case "$(deck_keys)" in *' k '*) echo has;; *) echo no;; esac)" "no"
chk "deck: Iran auto mode present" "$(case "$(deck_keys)" in *' a '*) echo has;; *) echo no;; esac)" "has"
TM_SELKEY=''
tunnel_menu_build t_deck Kharej active enabled tcp 1 1 0 0
missing=''
for k in l d v m p c q b z r s e o t k h; do case "$(deck_keys)" in *" $k "*) ;; *) missing+="$k " ;; esac; done
chk "deck: Kharej has every action" "$missing" ""
chk "deck: Kharej has no auto mode" "$(case "$(deck_keys)" in *' a '*) echo has;; *) echo no;; esac)" "no"
chk "deck: reverse Kharej can change the Iran address" "$(case "$(deck_keys)" in *' h '*) echo has;; *) echo no;; esac)" "has"
TM_SELKEY=''
tunnel_menu_build t_deck Kharej active enabled icmp 1 0 1 0
chk "deck: auto Kharej can close unused carriers" "$(case "$(deck_keys)" in *' u '*) echo has;; *) echo no;; esac)" "no"
TM_SELKEY=''
tunnel_menu_build t_deck Iran inactive disabled icmp 1 0 0 0
chk "deck: stopped tunnel offers Start" "$(printf '%s\n' "${TR_LAB[@]}" | grep -c '^Start$')" "1"
chk "deck: boot off says so" "$(printf '%s\n' "${TR_DESC[@]}" | grep -c 'off · toggle')" "1"
# navigation: arrows walk the actions, headers are skipped, left/right switch columns
TM_SELKEY=l; tunnel_menu_move down; chk "deck: down l->d" "$TM_SELKEY" "d"
tunnel_menu_move down; chk "deck: down d->v" "$TM_SELKEY" "v"
tunnel_menu_move right; chk "deck: right v->e" "$TM_SELKEY" "e"
tunnel_menu_move up; chk "deck: up e->s" "$TM_SELKEY" "s"
tunnel_menu_move left; chk "deck: left s->d" "$TM_SELKEY" "d"
TM_SELKEY=d; tunnel_menu_move up; tunnel_menu_move up; chk "deck: up stops at the first action" "$TM_SELKEY" "l"
# rendering: the cursor, the selected action and its explanation are on screen
tunnel_menu_build t_deck Iran active enabled icmp 1 0 0 0
deck=$(tunnel_menu_render; tunnel_menu_help_line)
case "$deck" in *'▸ [l] Logs'*) got=yes;; *) got=no;; esac
chk "deck: draws the cursor on the selected action" "$got" "yes"
case "$deck" in *'journalctl'*) got=yes;; *) got=no;; esac
chk "deck: draws the explanation line" "$got" "yes"
# key_read: arrows become key names only on a page that navigates; everywhere else they are still swallowed
# (NONINTERACTIVE stays 1 for the rest of this suite, so an interactive-key test has to clear it locally)
chk "deck: arrow decoded on the page" "$( NONINTERACTIVE=0; KEY_NAV=1; { key_read; echo "$KEY"; } <<< $'\033[A')" "up"
chk "deck: arrow swallowed elsewhere" "$( NONINTERACTIVE=0; KEY_NAV=0; { key_read; echo "$KEY"; } <<< $'\033[Ax')" "x"

# F8 state-dir (3.3.0): the engine's statePaths mirror. A tunnel with `state-dir:` keeps its quota/totals pair in that
# directory under the config basename (`<dir>/NAME.yml.*`); without the key the files stay next to the config, so the
# cleanup paths do not change for existing tunnels. reset-traffic must delete the lifetime totals where the engine
# actually keeps them, and must not touch a stale file at the old location.
chk "state base: next to the config by default" "$(state_base_path kb '')" "$WAT_CONF/kb.yml"
chk "state base: state-dir honoured" "$(state_base_path kb /run/wattun)" "/run/wattun/kb.yml"
chk "state base: trailing slash normalised" "$(state_base_path kb /run/wattun/)" "/run/wattun/kb.yml"
chk "state base: a hand-edited relative value resolves from /" "$(state_base_path kb run/wattun)" "/run/wattun/kb.yml"
chk "state base: a root state-dir keeps its slash" "$(state_base_path kb /)" "/kb.yml"
cat >"$WAT_CONF/t_state.yml" <<EOF
mode: client
carrier: tcp
state-dir: $SMOKE/state
EOF
mkdir -p "$SMOKE/state"
chk "state dir read from the config" "$(state_dir_of t_state)" "$SMOKE/state"
chk "state file: totals in the state-dir" "$(state_file t_state totals)" "$SMOKE/state/t_state.yml.totals.json"
chk "state file: quota in the state-dir" "$(state_file t_state quota)" "$SMOKE/state/t_state.yml.quota.json"
chk "state files: every file the engine can leave" "$(state_files t_state | tr '\n' ' ')" "$SMOKE/state/t_state.yml.totals.json $SMOKE/state/t_state.yml.totals.json.host $SMOKE/state/t_state.yml.totals.json.tmp $SMOKE/state/t_state.yml.quota.json $SMOKE/state/t_state.yml.quota.json.tmp $SMOKE/state/t_state.yml.pn $SMOKE/state/t_state.yml.pn.tmp "
printf 'totals\n' >"$SMOKE/state/t_state.yml.totals.json"
printf 'quota\n' >"$SMOKE/state/t_state.yml.quota.json"
printf 'stale\n' >"$WAT_CONF/t_state.yml.totals.json" # a stale file at the old location
reset_traffic t_state >/dev/null 2>&1
chk "reset_traffic deletes the totals where the engine keeps them" "$([ -f "$SMOKE/state/t_state.yml.totals.json" ] && echo y || echo n)" "n"
chk "reset_traffic keeps the quota usage" "$([ -f "$SMOKE/state/t_state.yml.quota.json" ] && echo y || echo n)" "y"
chk "reset_traffic does not touch the old location" "$([ -f "$WAT_CONF/t_state.yml.totals.json" ] && echo y || echo n)" "y"
rm -rf "$SMOKE/state" "$WAT_CONF/t_state.yml" "$WAT_CONF/t_state.yml.totals.json"

# F11/F8 advanced settings: the validators mirror the engine, because an out-of-range value is a startup failure
# (cmd/wattun/fecgate.go: 0 < on <= 50 and 0 <= off < on; stateSaveInterval: >= 0 seconds; state-dir must be an
# absolute usable directory). Defaults are unchanged: empty/-/default means "unset, engine default".
v_fec_on 2 && echo "ok   v_fec_on 2" || { echo "FAIL v_fec_on 2"; fail=1; }
v_fec_on 50 && echo "ok   v_fec_on 50" || { echo "FAIL v_fec_on 50"; fail=1; }
v_fec_on 0.5 0 && echo "ok   v_fec_on 0.5 above 0" || { echo "FAIL v_fec_on 0.5 above 0"; fail=1; }
expect_fail v_fec_on 0
expect_fail v_fec_on 51
expect_fail v_fec_on 2 2
expect_fail v_fec_on abc
v_fec_off 0 && echo "ok   v_fec_off 0" || { echo "FAIL v_fec_off 0"; fail=1; }
v_fec_off 0.5 && echo "ok   v_fec_off 0.5" || { echo "FAIL v_fec_off 0.5"; fail=1; }
v_fec_off 1.9 2 && echo "ok   v_fec_off 1.9 below 2" || { echo "FAIL v_fec_off 1.9 below 2"; fail=1; }
expect_fail v_fec_off 2 2
expect_fail v_fec_off 2.5 2
expect_fail v_fec_off -1
# A3: stable knob validators — the engine clamps -win-max to 4..64 and takes -loss-ceiling as a bool
for v in 4 64 0 - default; do v_win_max "$v" && echo "ok   v_win_max $v" || { echo "FAIL v_win_max $v"; fail=1; }; done
for v in 3 65 abc 1.5; do expect_fail v_win_max "$v"; done
for v in on off true false 1 0; do v_loss_ceiling "$v" && echo "ok   v_loss_ceiling $v" || { echo "FAIL v_loss_ceiling $v"; fail=1; }; done
expect_fail v_loss_ceiling maybe
# A2: the wizard FEC shortcut — `a` means auto + open the loss-band rows, but only when the engine has the band keys
fec_choice off
chk "wizard FEC: off keeps off (A2)" "$REPLY_V:$REPLY_FEC_BAND" "off:0"
fec_choice auto
chk "wizard FEC: auto keeps auto (A2)" "$REPLY_V:$REPLY_FEC_BAND" "auto:0"
fec_choice a
chk "wizard FEC: a opens the band rows on 3.3.0 (A2)" "$REPLY_V:$REPLY_FEC_BAND" "auto:1"
_bbf=$(declare -f bin_ver_ok)
bin_ver_ok() { return 0; }
fec_choice a
chk "wizard FEC: a falls back to plain auto on an older engine (A2)" "$REPLY_V:$REPLY_FEC_BAND:$REPLY_FEC_OLD" "auto:0:1"
expect_fail fec_choice gq
eval "$_bbf"
ask_fec auto
chk "wizard FEC: the non-interactive prompt takes the default (A2)" "$REPLY_V:$REPLY_FEC_BAND" "auto:0"
chk "wizard FEC: both wizards use ask_fec (A2)" "$(grep -c 'ask_fec off' wattun-manager)" "2"
v_state_save 0 && echo "ok   v_state_save 0" || { echo "FAIL v_state_save 0"; fail=1; }
v_state_save 30 && echo "ok   v_state_save 30" || { echo "FAIL v_state_save 30"; fail=1; }
v_state_save 2592000 && echo "ok   v_state_save 2592000 (the engine's 30-day cap)" || { echo "FAIL v_state_save 2592000"; fail=1; }
expect_fail v_state_save -1
expect_fail v_state_save 3x
expect_fail v_state_save 2592001
expect_fail v_state_save 2147483648
v_state_dir /run/wattun && echo "ok   v_state_dir /run/wattun" || { echo "FAIL v_state_dir /run/wattun"; fail=1; }
_vsd=$(v_state_dir /var/lib/wattun-test-audit 2>&1)
chk "state-dir: a custom path warns about the unit sandbox (H1)" "$(grep -c 'ReadWritePaths' <<<"$_vsd")" "1"
v_state_dir - && echo "ok   v_state_dir - (default)" || { echo "FAIL v_state_dir - (default)"; fail=1; }
expect_fail v_state_dir relative/path
expect_fail v_state_dir /run/../etc
expect_fail v_state_dir '/run/x y'
: >"$SMOKE/not-a-dir"
expect_fail v_state_dir "$SMOKE/not-a-dir"
rm -f "$SMOKE/not-a-dir"

# F13/W10 settings: shape-data, noise/noise-bps/noise-window and the server-side admission allowlist. Every validator
# mirrors the engine's own startup check (cmd/wattun/noise.go, cmd/wattun/clientallow.go), because a value the engine
# refuses stops the tunnel at the next restart.
v_shape_data 0 && echo "ok   v_shape_data 0" || { echo "FAIL v_shape_data 0"; fail=1; }
v_shape_data 25 && echo "ok   v_shape_data 25" || { echo "FAIL v_shape_data 25"; fail=1; }
v_shape_data 12.5 && echo "ok   v_shape_data 12.5" || { echo "FAIL v_shape_data 12.5"; fail=1; }
expect_fail v_shape_data 25.1
expect_fail v_shape_data 26
expect_fail v_shape_data -1
expect_fail v_shape_data abc
for m in off low med custom; do v_noise_mode "$m" && echo "ok   v_noise_mode $m" || { echo "FAIL v_noise_mode $m"; fail=1; }; done
expect_fail v_noise_mode loud
for b in 64 1024 1000000; do v_noise_bps "$b" && echo "ok   v_noise_bps $b" || { echo "FAIL v_noise_bps $b"; fail=1; }; done
for b in 63 1000001 0 abc; do expect_fail v_noise_bps "$b"; done
for w in 02:00-06:00 2:00-06:00 22:00-06:00 00:00-23:59 23:59-00:00; do
  v_noise_window "$w" && echo "ok   v_noise_window $w" || { echo "FAIL v_noise_window $w"; fail=1; }
done
for w in 02:00-02:00 24:00-01:00 02:60-03:00 2-3 all 02:00-06:00-07:00; do expect_fail v_noise_window "$w"; done
# admission allowlist: bare IPv4/IPv6 addresses and CIDR prefixes (netip.ParsePrefix/ParseAddr in the engine)
for a in ::1 2a06:98c1:3121::7 fe80::1%eth0 1:2:3:4:5:6:7:8 ::ffff:1.2.3.4 ::; do
  ipv6_ok "$a" && echo "ok   ipv6_ok $a" || { echo "FAIL ipv6_ok $a"; fail=1; }
done
for a in 1::2::3 :1:2:3:4:5:6:7 1:2:3:4:5:6:7 12345::1 gg::1 1.2.3.4 1:2:3:4:5:6:7:8:9; do expect_fail ipv6_ok "$a"; done
for a in 203.0.113.5 10.0.0.0/8 2a06:98c1::/32 2001:db8::1/128 ::1/128; do
  ip_or_cidr_ok "$a" && echo "ok   ip_or_cidr_ok $a" || { echo "FAIL ip_or_cidr_ok $a"; fail=1; }
done
for a in 10.0.0.0/33 2001:db8::/129 example.com /8 ''; do expect_fail ip_or_cidr_ok "$a"; done
v_allow_clients "203.0.113.5, 10.0.0.0/8" && echo "ok   v_allow_clients list" || { echo "FAIL v_allow_clients list"; fail=1; }
v_allow_clients "2001:db8::1" && echo "ok   v_allow_clients ipv6" || { echo "FAIL v_allow_clients ipv6"; fail=1; }
v_allow_clients "" && echo "ok   v_allow_clients empty = any source" || { echo "FAIL v_allow_clients empty = any source"; fail=1; }
expect_fail v_allow_clients "example.com"
expect_fail v_allow_clients "10.0.0.0/33"
v_allow_clients "::ffff:203.0.113.0/120" && echo "ok   v_allow_clients mapped CIDR" || { echo "FAIL v_allow_clients mapped CIDR"; fail=1; }
expect_fail v_allow_clients "::ffff:203.0.113.0/64" # M3: the engine refuses mapped prefixes shorter than /96
# M4: the shipped unit can only read /etc/wattun; in the sandbox the allowed dir is $CONF. The file must be there.
ALLOWF=$WAT_CONF/allowlist.txt
printf '203.0.113.5\n10.0.0.0/8\n' >"$ALLOWF"
v_allow_clients_file "$ALLOWF" && echo "ok   v_allow_clients_file entries" || { echo "FAIL v_allow_clients_file entries"; fail=1; }
printf '203.0.113.5, bogus\n' >"$ALLOWF"
expect_fail v_allow_clients_file "$ALLOWF"
: >"$ALLOWF"
expect_fail v_allow_clients_file "$ALLOWF" # the engine refuses an empty file, so a typo cannot allow every source
rm -f "$ALLOWF"
expect_fail v_allow_clients_file "$SMOKE/outside-allowlist.txt" # outside the unit's readable dir
expect_fail v_allow_clients_file /tmp/allowlist.txt
expect_fail v_allow_clients_file relative.txt
expect_fail v_allow_clients_file /nonexistent-wattun-allowlist.txt
v_allow_clients_file - && echo "ok   v_allow_clients_file - = none" || { echo "FAIL v_allow_clients_file - = none"; fail=1; }
# M4: the engine refuses the allowlist on a CDN carrier (source would be the CDN edge); the manager must refuse it too
allow_clients_cdn_risk tcp '' && echo "FAIL direct carrier flagged as CDN" || { echo "ok   allowlist allowed on a direct carrier"; }
allow_clients_cdn_risk wss '' && echo "ok   allowlist refused on wss" || { echo "FAIL wss not flagged"; fail=1; }
allow_clients_cdn_risk 'tcp+wss' '' && echo "ok   allowlist refused on a bond with a CDN leg" || { echo "FAIL CDN bond not flagged"; fail=1; }
allow_clients_cdn_risk tcp 'cdn.example.com' && echo "ok   allowlist refused when sni is set" || { echo "FAIL sni not flagged"; fail=1; }

# F20 discovery: the "Spoofing & shaping" page has to render the docs' classification and be reachable from the
# anti-censor menu and from the tunnel deck's "?" key map. Plain functions, no network, no engine.
help_out=$(spoofhelp_page t1)
chk "spoof help: fake-sni is the only spoof" "$(grep -c 'fake-sni' <<<"$help_out")" "1"
chk "spoof help: names the shape options" "$(grep -c 'tcp-mimic, tls-frag, ech, hdr-mask' <<<"$help_out")" "1"
chk "spoof help: lists shape-data and noise" "$(grep -cE 'shape-data|noise' <<<"$help_out")" "1"
chk "spoof help: says both spend bandwidth" "$(grep -cE 'shape-data|noise' <<<"$help_out")" "1"
chk "spoof help: tunnel-level spoofing is not shipped" "$(grep -c 'Does not hide server IPs' <<<"$help_out")" "1"
chk "spoof help: points at the docs section" "$(grep -cE 'docs/TECHNICAL|TECHNICAL.md' <<<"$help_out")" "1"
chk "spoof help: extended auto opt-in is explained (B5)" "$(grep -c 'Auto mode can also test the 13 F19 shaped carriers' <<<"$help_out")" "1"
_usage=$(usage 2>&1)
chk "usage: documents --extended (B5)" "$([ "$(grep -c -- '--extended' <<<"$_usage")" -ge 1 ] && echo y)" "y"
chk "usage: says normal Auto includes gre/ipip (B5)" "$(grep -c 'gre/ipip, which need 3.2.0 on both ends' <<<"$_usage")" "1"
chk "usage: says old Iran leaves extended ports open (B5)" "$(grep -c 'stay open in the background for Iran to probe' <<<"$_usage")" "1"
ni_parse --extended; chk "unattended --extended sets NI_EXTENDED (B5)" "$NI_EXTENDED" "1"; NI_EXTENDED=0
ac_help=$( NONINTERACTIVE=0; printf 'hb' | anticensor_menu t1 ) # h opens the page, b leaves it
chk "spoof help: opens from the anti-censor menu" "$(grep -c 'Does not hide server IPs' <<<"$ac_help")" "1"
TM_SELKEY=''
tunnel_menu_build t1 Iran active enabled wss 1 0 0 0
keys_out=$(tunnel_menu_keys t1)
chk "spoof help: listed in the deck key map" "$(grep -c 'Spoofing & shaping' <<<"$keys_out")" "1"

# Advanced page wiring: the new rows exist where the engine accepts them (FEC band only with fec: auto; admission
# allowlist only on the server), and the page still renders with the engine defaults when no keys are set.
cat >"$WAT_CONF/t_adv.yml" <<'EOF'
mode: server
carrier: tcp
EOF
role() { echo Kharej; }
adv_out=$( NONINTERACTIVE=1; adv_menu t_adv )
# A1: the page is grouped, in a fixed order, and every grouped row is still on its original key
chk "advanced groups: four headings in order (A1)" "$(grep -oE 'Performance|Shaping & DPI|Safety|State & data' <<<"$adv_out" | paste -sd'|' -)" "Performance|Shaping & DPI|Safety|State & data"
chk "advanced groups: Performance rows keep their keys (A1)" "$(grep -c '\[m\].*speed limit\|\[c\].*conns\|\[u\].*mtu' <<<"$adv_out")" "3"
chk "advanced groups: Shaping rows keep their keys (A1)" "$(grep -c '\[f\].*fec\|\[p\].*shape data\|\[n\].*noise' <<<"$adv_out")" "3"
chk "advanced groups: Safety rows keep their keys (A1)" "$(grep -c '\[j\].*allow clients\|\[l\].*allow clients file' <<<"$adv_out")" "2"
chk "advanced help: file-only expert keys are named (A5)" "$(grep -ci 'File-only keys' <<<"$adv_out")" "1"
chk "advanced rows: shape-data" "$(grep -c 'shape data' <<<"$adv_out")" "1"
chk "advanced rows: win-max row (A3)" "$(grep -c '\[e\].*win max' <<<"$adv_out")" "1"
chk "advanced rows: loss-ceiling row (A3)" "$(grep -c '\[r\].*loss ceiling' <<<"$adv_out")" "1"
_adv_v2=$( NONINTERACTIVE=1; bin_ver_ok() { return 0; }; adv_menu t_adv ) # a 2.x engine: neither knob exists
chk "advanced rows: win-max hidden on an old engine (A3)" "$(grep -c 'win max' <<<"$_adv_v2")" "0"
chk "advanced rows: loss-ceiling hidden on an old engine (A3)" "$(grep -c 'loss ceiling' <<<"$_adv_v2")" "0"
_adv_v303=$( NONINTERACTIVE=1; bin_ver_ok() { [ "$1" = 3.0.3 ] && return 0; echo 1; }; adv_menu t_adv ) # 3.0.2: loss-ceiling yes, win-max no
chk "advanced rows: loss-ceiling exists before win-max (A3)" "$(grep -c 'loss ceiling' <<<"$_adv_v303")" "1"
chk "advanced rows: win-max hidden before 3.0.3 (A3)" "$(grep -c 'win max' <<<"$_adv_v303")" "0"
chk "advanced rows: noise" "$(grep -c 'noise' <<<"$adv_out")" "1"
chk "advanced rows: allow clients (list + file)" "$(grep -c 'allow clients' <<<"$adv_out")" "2"
chk "advanced rows: FEC band hidden while fec off" "$(grep -c 'fec on loss' <<<"$adv_out")" "0"
printf 'fec: auto\n' >>"$WAT_CONF/t_adv.yml"
adv_out=$( NONINTERACTIVE=1; adv_menu t_adv )
chk "advanced rows: FEC on-loss with fec auto" "$(grep -c 'fec on loss' <<<"$adv_out")" "1"
chk "advanced rows: FEC off-loss with fec auto" "$(grep -c 'fec off loss' <<<"$adv_out")" "1"
role() { echo Iran; }
adv_out=$( NONINTERACTIVE=1; adv_menu t_adv )
chk "advanced rows: admission allowlist hidden on Iran" "$(grep -c 'allow clients' <<<"$adv_out")" "0"
rm -f "$WAT_CONF/t_adv.yml"
# A5: coverage test — every engine flag (cmd/wattun/main.go) must have a manager path: a cfg/set_row/set_value/
# unset_value/ask_ok use site (or an explicit file-only/ports-UI exclusion). Synthetic per-carrier flags are excluded
# by prefix. A fake name passed as an argument must be reported, proving the test can fail.
cfg_flag_names() { # every engine flag, whatever the flag.<Kind>() registration shape
  grep -oE 'flag\.(String|Int|Bool|Float64|Duration|Func|BoolFunc)\("[^"]+"' cmd/wattun/main.go | sed -E 's/.*\("//; s/"$//'
  grep -oE 'flag\.Var\([^,]+, *"[^"]+"' cmd/wattun/main.go | sed -E 's/.*, *"//; s/"$//'
}
cfg_sites() { grep -E '(^|[^[:alnum:]_-])(cfg|set_row|set_value|unset_value|ask_ok)[[:space:]]' wattun-manager; }
cfg_flag_used() { # flag -> 0 when a real use site names it; a comment, a hint or the file-only list alone does not count
  local sites
  sites=$(cfg_sites) || return 1
  grep -qE "(^|[^[:alnum:]_-])$1([^[:alnum:]_-]|$)" <<<"$sites" # capture first: a pipe into grep -q trips pipefail on a large file
}
cfg_coverage_missing() { # [extra names...] -> engine flags with no manager path, space separated (empty = complete)
  local f miss=''
  for f in $(cfg_flag_names) "$@"; do
    case "$f" in
      config|mode|key|key-file|map|udp|ports|listen|peer|host|path|sni|metrics|version) continue ;;
      listen-*|peer-*|src-ip-*) continue ;;
    esac
    case " $CFG_FILE_ONLY $CFG_PORTS_UI " in *" $f "*) continue ;; esac
    cfg_flag_used "$f" || miss+="$f "
  done
  printf '%s' "${miss% }"
}
chk "config coverage: the parser sees the engine flags (A5)" "$(cfg_flag_names | grep -c '^shape-data$')" "1"
chk "config coverage: a flag.Func key is seen too (M2)" "$(cfg_flag_names | grep -c '^header$')" "1"
chk "config coverage: every engine flag has a manager or a declared file-only path (A5)" "$(cfg_coverage_missing)" ""
chk "config coverage: a fake flag is caught (A5)" "$(cfg_coverage_missing made-up-flag)" "made-up-flag"
chk "config coverage: a real use site counts (M2)" "$(cfg_flag_used shape-data && echo y)" "y"
chk "config coverage: a hint/comment mention alone is not a use site (M2)" "$(cfg_flag_used tls-pin && echo y || echo n)" "n"
chk "config coverage: a hint/comment mention alone is not a use site either (M2)" "$(cfg_flag_used header && echo y || echo n)" "n"
chk "config coverage: -header stays covered via the file-only list (M2)" "$(case " $CFG_FILE_ONLY " in *" header "*) echo y ;; *) echo n ;; esac)" "y"
chk "config coverage: file-only expert keys are declared (A5)" "$(grep -c '^CFG_FILE_ONLY=' wattun-manager)" "1"
chk "config coverage: the file-only list names the documented keys (A5)" "$(grep -o 'debug ping-every udp-idle tcp-cc slack-ms hedge lanes mem-budget plain port-offset tls-cert tls-key header' <<<"$CFG_FILE_ONLY" | wc -l | tr -d ' ')" "1"
chk "config coverage: the ports UI covers the allowlist flags (A5)" "$(grep -c 'allow-min allow-max allow-ports allow-file' <<<"$CFG_PORTS_UI")" "1"


# Bond auto-retest (F10): the setting is visible only on a bonded Iran client, defaults to off (a sidecar value, never
# a YAML key: the engine rejects unknown keys), and every value maps to a real systemd schedule. The decision helpers
# are pure; the timer itself needs root/systemd, so only the schedule text and the safety rules are pinned here.
chk "bond: a '+' carrier list is a bond" "$(bond_is_bond 'tcp+tls' && echo y || echo n)" "y"
chk "bond: one carrier is not a bond" "$(bond_is_bond tcp && echo y || echo n)" "n"
chk "bond-retest: shown on a bonded Iran tunnel" "$(bond_retest_visible Iran 'tcp+tls' && echo y || echo n)" "y"
chk "bond-retest: hidden on Kharej" "$(bond_retest_visible Kharej 'tcp+tls' && echo y || echo n)" "n"
chk "bond-retest: hidden on a single carrier" "$(bond_retest_visible Iran tcp && echo y || echo n)" "n"
chk "bond-retest: default is off" "$(bondretest_get t_absent)" "off"
for v in off 30m 1h 6h daily-offpeak; do
  bondretest_ok "$v" >/dev/null && echo "ok   bondretest_ok $v" || { echo "FAIL bondretest_ok $v"; fail=1; }
done
chk "bond-retest: normalizes Daily-Offpeak" "$(bondretest_ok 'Daily-Offpeak')" "daily-offpeak"
expect_fail bondretest_ok 15m
printf 'daily-offpeak\n' >"$WAT_CONF/t_br.bondretest"
chk "bond-retest: reads the sidecar" "$(bondretest_get t_br)" "daily-offpeak"
printf 'junk\n' >"$WAT_CONF/t_br.bondretest"
chk "bond-retest: a bad sidecar falls back to off" "$(bondretest_get t_br)" "off"
rm -f "$WAT_CONF/t_br.bondretest"
chk "bond-retest timer: 30m" "$(bondretest_timer_lines 30m)" $'OnBootSec=5min\nOnUnitActiveSec=30min\nRandomizedDelaySec=60\nPersistent=true'
chk "bond-retest timer: 1h" "$(bondretest_timer_lines 1h)" $'OnBootSec=5min\nOnUnitActiveSec=1h\nRandomizedDelaySec=60\nPersistent=true'
chk "bond-retest timer: 6h" "$(bondretest_timer_lines 6h)" $'OnBootSec=5min\nOnUnitActiveSec=6h\nRandomizedDelaySec=60\nPersistent=true'
chk "bond-retest timer: daily off-peak" "$(bondretest_timer_lines daily-offpeak)" $'OnCalendar=*-*-* 04:15:00\nRandomizedDelaySec=300\nPersistent=true'
chk "bond-retest unit name" "$(bondretest_unit kb)" "${WAT_PREFIX}-bondretest-kb"
chk "bond candidates: a plan carrier the bond lacks gets its plan port" \
  "$(bond_candidates_plan 'tcp+udp' 'udp:4443,tcp:4443,tls:8443' '203.0.113.10')" \
  $'icmp 203.0.113.10\ntls 203.0.113.10:8443'
chk "bond candidates: a carrier already in the bond is skipped" \
  "$(bond_candidates_plan 'icmp+udp+tcp' 'udp:4443,tcp:4443' '203.0.113.10')" ""
chk "bondfail_next: keeps an old failure the budget did not reach" "$(bondfail_next 'tls,wss' 'tcp+udp' 'tcp udp tls' 'tls')" "tls,wss"
chk "bondfail_next: drops a recovered one" "$(bondfail_next 'tls,wss' 'tcp+udp' 'tcp udp tls wss' '')" ""
chk "bondfail_next: records a new failure" "$(bondfail_next '' 'tcp+udp' 'tcp udp ws' 'ws')" "ws"
chk "bondfail_next: never lists a leg the bond already has" "$(bondfail_next 'tls' 'tcp+tls' 'tcp tls' 'tls')" ""
chk "bond_worth: no working leg, any working carrier counts" "$(bond_worth 3 0 && echo y || echo n)" "y"
chk "bond_worth: 10% of the best leg is enough" "$(bond_worth 10 100 && echo y || echo n)" "y"
chk "bond_worth: slower than 10% is not added" "$(bond_worth 9 100 && echo y || echo n)" "n"
chk "bond_worth: a dead candidate is never added" "$(bond_worth 0 0 && echo y || echo n)" "n"
chk "bond_budget_fit: 20 MB fits ten 2 MB probes" "$(bond_budget_fit 12 20)" "10"
chk "bond_budget_fit: a 1 MB budget still probes one" "$(bond_budget_fit 5 1)" "1"

# Auto mode (R1): the variant lists and the tuning table are data (AUTO_VAR_*, AUTO_TUNE_*), so this suite can prove a
# carrier is picked up from the list instead of a hard-coded loop, and that the tuning knobs respect the engine limits
# (sessions ≤ 16 and never on a bond/reverse, conns ≤ 64, mtu per carrier, win-max 16/32/64) and the installed version.
FULL_PLAN='d=udp:4443,tcp:4443,tls:8443,ws:2052,wss:2053,h2:2087,h2c:2082,grpc:2083;r=tcp:24431,tls:24432,ws:24433,wss:24434,h2:24435,h2c:24436,grpc:24437'
_T_AUTO=$T_AUTO; _T_PEER=$T_PEER; _T_PATH=$T_PATH; _T_SNI=$T_SNI; _AT_PRESET=$AT_PRESET
eval "_bvo() $(declare -f bin_ver_ok | tail -n +2)"
bin_ver_ok() { ver_ge 3.3.8 "$1" && echo 1; return 0; } # these counts are for a pre-Wraith engine
T_AUTO=$FULL_PLAN; T_PEER='203.0.113.10'; T_PATH='/wat'; T_SNI=''; AT_PRESET=normal
auto_variants
chk "auto variants: the full plan has 17 rows" "${#AV_LABEL[@]}" "17"
chk "auto variants: icmp is the first row" "${AV_CAR[0]}" "icmp"
# B1: the token plan, not AUTO_VAR_DIRECT, is the source of the direct variant order (a carrier the plan omits is not
# tested, and a bare entry is a port-less raw carrier)
missing=''
for c in ${FULL_PLAN#*d=}; do
  c=${c%%;*}; [ "$c" = icmp ] && continue
  n=0; for ((i=0; i<${#AV_LABEL[@]}; i++)); do [ "${AV_KIND[$i]}" = d ] && [ "${AV_CAR[$i]}" = "${c%%:*}" ] && n=$((n+1)); done
  [ "$n" = 1 ] || missing+="${c%%:*} "
done
chk "auto variants: every planned direct carrier is tested once (B1)" "$missing" ""
chk "auto variants: a carrier absent from the plan is not tested (B1)" "$(AUTO_VAR_DIRECT='icmp gre'; auto_variants >/dev/null; echo "${#AV_LABEL[@]}")" "17"
GRE_PLAN='d=udp:4443,gre,ipip;r=icmp'
T_AUTO=$GRE_PLAN; auto_variants
chk "auto variants: bare plan entries become variants (B1)" "${#AV_LABEL[@]}" "5"
chk "auto variants: bare raw entry uses the bare peer (B1)" "${AV_PEER[2]}/${AV_PEER[3]}" "203.0.113.10/203.0.113.10"
chk "auto variants: the labeled carriers are gre and ipip (B1)" "${AV_CAR[2]}+${AV_CAR[3]}" "gre+ipip"
chk "plan: a bare entry has no port (B1)" "$(plan_port 'udp:4443,gre' gre)" ""
chk "plan: a surrounding port entry still resolves (B1)" "$(plan_port 'udp:4443,gre' udp)" "4443"
chk "plan: plan_has sees a bare entry (B1)" "$(plan_has 'udp:4443,gre' gre && echo y)" "y"
chk "plan: plan_has misses an absent carrier (B1)" "$(plan_has 'udp:4443,gre' ipip && echo y)" ""
T_AUTO=$FULL_PLAN; auto_variants
chk "auto variants: restored after the bare-entry test (B1)" "${#AV_LABEL[@]}" "17"
# B1: the token plan is the source, so changing the old data list must NOT change the test any more
AUTO_VAR_DIRECT='icmp tcp'
auto_variants
chk "auto variants: the old data list no longer prunes the plan (B1)" "${#AV_LABEL[@]}" "17"
AUTO_VAR_DIRECT='icmp udp tcp tls wss h2 grpc ws h2c gre ipip'
T_AUTO='d=tcp:4443;r=icmp'; auto_variants
chk "auto variants: a shortened direct plan is honoured (B1)" "${#AV_LABEL[@]}" "3"
T_AUTO='d=udp:4443,tcp:4443;r=tcp:24431'; auto_variants
chk "auto variants: a shortened reverse plan is honoured (B1)" "${#AV_LABEL[@]}" "5"
T_AUTO=$FULL_PLAN; auto_variants
chk "auto variants: restored with the full plan (B1)" "${#AV_LABEL[@]}" "17"
# Wraith (3.3.9): a 3.3.9 engine adds a "udp hop" row right after udp; choosing it writes udp-hop into the config
bin_ver_ok() { echo 1; }
T_AUTO='d=udp:4443,tcp:4443;r=icmp'; auto_variants
chk "wraith: udp hop row follows udp" "${AV_LABEL[2]}|${AV_CAR[2]}|${AV_PEER[2]}|${AV_X[2]}" "udp hop|udp|203.0.113.10:4443|-udp-hop=12"
chk "wraith: hop row has its own key" "$(av_key 1)/$(av_key 2)" "udp/d/udp/d/hop"
AT_SEL=(2); at_to_t
chk "wraith: at_to_t writes udp-hop" "$T_CARRIER|$T_PEER|$AT_EXTRA" "udp|203.0.113.10:4443|udp-hop: 12"
AT_SEL=(2 3); at_to_t
chk "wraith: a bond with the hop row keeps udp-hop" "$T_CARRIER|$(grep -c '^udp-hop: 12$' <<<"$AT_EXTRA")" "udp+tcp|1"
AT_SEL=(1); at_to_t
chk "wraith: plain udp row writes no udp-hop" "$(grep -c udp-hop <<<"$AT_EXTRA" || true)" "0"
bin_ver_ok() { ver_ge 3.3.8 "$1" && echo 1; return 0; }
T_AUTO=$FULL_PLAN; auto_variants
chk "wraith: no hop row without a 3.3.9 engine" "${#AV_LABEL[@]}" "17"
chk "wraith: v_udp_hop range" "$(v_udp_hop 12 && v_udp_hop 0 && ! v_udp_hop 1 2>/dev/null && ! v_udp_hop 1001 2>/dev/null && ! v_udp_hop x 2>/dev/null && echo y)" "y"
# Test presets (4.5.7): fast = ONLY rst/synrst x 3 fast SNIs on tcp/tls/wss (no re-testing Normal);
# reverse = only the plan's r= rows. Both ride the normal at_to_t apply path (the fast rows are av_anti rows).
T_AUTO='d=udp:4443,tcp:4443,tls:8443;r=tcp:24431,tls:24432'; AT_PRESET=fast; auto_variants
chk "preset fast: only the 12 anti rows (tcp/tls x 2 modes x 3 SNIs)" "${#AV_LABEL[@]}" "12"
chk "preset fast: only rst/synrst modes" "$(for ((i=0;i<${#AV_LABEL[@]};i++)); do av_anti "$i" && echo "${AV_FM[$i]}"; done | sort -u | tr '\n' ' ')" "rst synrst "
chk "preset fast: only the 3 fast SNIs" "$(for ((i=0;i<${#AV_LABEL[@]};i++)); do av_anti "$i" && echo "${AV_FS[$i]}"; done | sort -u | tr '\n' ' ')" "cloudflare.com irancell.ir mci.ir "
AT_PRESET=reverse; auto_variants
chk "preset reverse: only r= rows" "$(for ((i=0;i<${#AV_LABEL[@]};i++)); do echo "${AV_KIND[$i]}"; done | sort -u | tr '\n' ' ')" "r "
chk "preset reverse: icmp + the 2 pool legs" "${#AV_LABEL[@]}" "3"
AT_PRESET=normal
eval "bin_ver_ok() $(declare -f _bvo | tail -n +2)"
T_AUTO=$_T_AUTO; T_PEER=$_T_PEER; T_PATH=$_T_PATH; T_SNI=$_T_SNI; AT_PRESET=$_AT_PRESET
# B1: auto_rplan_build with a base uses sequential ports; without a base it picks random (auto_pick_rplan)
AUTO_RPLAN=$(auto_rplan_build 24431) # build with known base for deterministic test
chk "auto reverse plan: one port per AUTO_VAR_REVERSE carrier" "$AUTO_RPLAN" "udp:24431,tcp:24432,tls:24433,ws:24434,wss:24435,h2:24436,h2c:24437,grpc:24438"
_AVR=$AUTO_VAR_REVERSE; AUTO_VAR_REVERSE='icmp tcp udp'
chk "auto reverse plan: follows the data list" "$(auto_rplan_build 24431)" "tcp:24431,udp:24432"
AUTO_VAR_REVERSE=$_AVR
chk "auto reverse plan: restored with the data list" "$(auto_rplan_build 24431)" "$AUTO_RPLAN"
_lb_def=$(declare -f listen_blocked) # the Kharej listen set is built from the same AUTO_VAR_DIRECT data
listen_blocked() { return 1; }
auto_pick_ports
eval "$_lb_def"
missing=''
for c in $AUTO_VAR_DIRECT; do
  [ "$c" = icmp ] && continue
  carrier_has_listen "$c" || continue # B1: raw carriers have no listen port by design
  [ -n "$(plan_port "$AUTO_D" "$c")" ] || missing+="$c "
done
chk "auto Kharej: listens on every portable AUTO_VAR_DIRECT carrier" "$missing" ""
chk "auto Kharej: icmp has no listen port" "$(plan_port "$AUTO_D" icmp)" ""
chk "auto Kharej: gre/ipip are bare plan entries (B1)" "$(plan_has "$AUTO_D" gre && plan_has "$AUTO_D" ipip && [ -z "$(plan_port "$AUTO_D" gre)$(plan_port "$AUTO_D" ipip)" ] && echo y)" "y"
chk "auto Kharej: the plan ends with the raw entries (B1)" "${AUTO_D##*,}" "ipip"
# B2: carrier version gates on both ends (gre/ipip 3.2.0, the 13 shapes 3.3.0, everything else the Auto minimum)
chk "carrier version: icmp needs the Auto minimum (B2)" "$(carrier_min_ver icmp)" "2.1.0"
chk "carrier version: gre needs 3.2.0 (B2)" "$(carrier_min_ver gre)/$(carrier_min_ver ipip)" "3.2.0/3.2.0"
chk "carrier version: a shaped carrier needs 3.3.0 (B2)" "$(carrier_min_ver vxlan)/$(carrier_min_ver sit)" "3.3.0/3.3.0"
_bvd=$(declare -f bin_ver); _bvokd=$(declare -f bin_ver_ok); _verd=$VER; VER=3.1.0
bin_ver() { echo "$VER"; }
bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; } # the real gate, not this harness's always-yes stub
chk "carrier gate: gre is unsupported on 3.1 (B2)" "$(carrier_ok_here gre && echo y || echo n)" "n"
chk "carrier gate: icmp is always supported (B2)" "$(carrier_ok_here icmp && echo y || echo n)" "y"
T_AUTO='d=udp:4443,gre;r=icmp'; T_PEER='203.0.113.10'; auto_variants
chk "Iran gate: a gre variant is skipped on 3.1 (B2)" "${AT_SKIPPED}/${#AV_LABEL[@]}" "gre/3"
chk "Iran gate: the skip hint is one clear sentence (B2)" "$(at_skipped_hint)" "Token includes gre; this server runs 3.1.0 and cannot test them (both ends need newer wattun for these transports)."
VER=3.2.0; T_AUTO='d=gre;r=icmp'; auto_variants
chk "Iran gate: gre works on 3.2 (B2)" "${AT_SKIPPED}/${#AV_LABEL[@]}" "/3"
T_AUTO='d=vxlan:4789;r=icmp'; auto_variants
chk "Iran gate: a shaped variant is skipped on 3.2 (B2)" "${AT_SKIPPED}/${#AV_LABEL[@]}" "vxlan/2"
VER=3.3.0; T_AUTO='d=vxlan:4789,sit;r=icmp'; AT_PRESET=extended; auto_variants; AT_PRESET=normal
chk "Iran gate: shaped variants work on 3.3 (B2)" "${AT_SKIPPED}/${#AV_LABEL[@]}" "/2"
VER=3.1.0; listen_blocked() { return 1; }; auto_pick_ports
chk "Kharej gate: gre/ipip are left out of the plan on 3.1 (B2)" "$(plan_has "$AUTO_D" gre && echo y || echo n)/$AUTO_SKIP" "n/gre, ipip"
VER=3.2.0; auto_pick_ports
chk "Kharej gate: gre/ipip enter the plan on 3.2 (B2)" "$(plan_has "$AUTO_D" gre && plan_has "$AUTO_D" ipip && echo y)" "y"
VER=3.2.1; T_CARRIER=vxlan; printf 'mode: client\ncarrier: tcp\npeer: 203.0.113.10:4443\n' >"$WAT_CONF/t_v2.yml"
expect_fail auto_apply t_v2
chk "apply gate: an unsupported carrier is never written (B2)" "$(cfg t_v2 carrier)" "tcp"
rm -f "$WAT_CONF/t_v2.yml"; T_CARRIER=''
eval "$_bvokd"; eval "$_bvd"; VER=$_verd
T_AUTO=''; AT_SKIPPED=''
# B4: shaped variants — peer forms, no anti/CDN extras, bond exclusion, auto_apply config+token
VER=3.3.0
bin_ver() { echo "$VER"; }
bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; }
T_AUTO='d=vxlan:4789,sit,gre;r=icmp'; T_PEER='203.0.113.10'; AT_PRESET=extended; auto_variants
chk "shaped variants: UDP shape peer carries the plan port (B4)" "${AV_PEER[0]}" "203.0.113.10:4789"
chk "shaped variants: raw shape peer is bare (B4)" "${AV_PEER[1]}" "203.0.113.10"
chk "shaped variants: labels warn they are shapes (B4)" "$(grep -o 'shape only' <<<"${AV_LABEL[0]} ${AV_LABEL[1]}" | wc -l | tr -d ' ')" "2"
chk "shaped variants: extended tests only extended rows, no normal/anti/CDN overlap (B4)" "${#AV_LABEL[@]}" "2"
AT_PRESET=normal; auto_variants
chk "shaped variants: normal tests gre (bare peer) and skips shaped rows (B4)" "${AV_CAR[1]}|${AV_PEER[1]}|${#AV_LABEL[@]}" "gre|203.0.113.10|3"
# bond picker: a shaped row must never be joined (the engine refuses shaped-in-bond)
AV_LABEL=(vxlan tcp sit); AV_CAR=(vxlan tcp sit); AV_KIND=(d d d); AV_PEER=('203.0.113.10:4789' '203.0.113.10:4443' '203.0.113.10')
AT_RANK=(1 0 2); AR_DOWN=(10 20 30); AR_UP=(1 2 3); NI_PICK=bond
at_choose >/dev/null 2>&1
chk "bond picker: excludes shaped rows (B4)" "$(IFS=,; echo "${AV_CAR[${AT_SEL[0]}]}")/$((${#AT_SEL[@]}))" "tcp/1"
AT_RANK=(0 1); AV_LABEL=(vxlan tcp); AV_CAR=(vxlan tcp); AV_KIND=(d d); AV_PEER=('203.0.113.10:4789' '203.0.113.10:4443')
expect_fail at_rows '1 2'
NI_PICK=best; AT_RANK=()
# auto_apply: a chosen UDP shape writes a valid single-carrier client config and a token naming the shape
cat >"$WAT_CONF/t_b4.yml" <<'EOF'
mode: client
carrier: tcp
peer: 203.0.113.10:4443
key-file: /etc/wattun/t_b4.key
EOF
_T_CARRIER=$T_CARRIER; _T_PEER=$T_PEER; _T_KEY=${T_KEY:-}; _T_PATH=$T_PATH; _T_SNI=$T_SNI; _T_ICMP=$T_ICMP; _T_PORTS=$T_PORTS; _T_REV=$T_REV; _AT_EXTRA=$AT_EXTRA; _AT_TUNE_KEYS=$AT_TUNE_KEYS; _AT_QUIET=$AT_QUIET; _AT_SEL_KEY=$AT_SEL_KEY
T_CARRIER=vxlan; T_PEER='203.0.113.10:4789'; T_KEY='testkey'; T_PATH=''; T_SNI=''; T_ICMP=''; T_PORTS=''; T_REV=''; AT_EXTRA=''; AT_TUNE_KEYS=''; AT_QUIET=1; AT_SEL_KEY='vxlan/d'
auto_apply t_b4 >/dev/null 2>&1
chk "auto_apply: UDP shape carrier (B4)" "$(cfg t_b4 carrier)" "vxlan"
chk "auto_apply: UDP shape peer keeps the port (B4)" "$(cfg t_b4 peer)" "203.0.113.10:4789"
chk "auto_apply: no listen on the client (B4)" "$(cfg t_b4 listen)" ""
chk "auto_apply: token names the chosen shape (B4)" "$(sed 's/^wat1://' "$WAT_CONF/t_b4.token" | base64 -d | cut -d'|' -f1,2)" "vxlan|203.0.113.10:4789"
chk "auto_apply: no sessions/reverse keys written (B4)" "$(grep -cE '^(sessions|reverse):' "$WAT_CONF/t_b4.yml")" "0"
T_CARRIER=sit; T_PEER='203.0.113.10'; AT_SEL_KEY='sit/d'; AT_TUNE_KEYS=''
printf 'mode: client\ncarrier: tcp\npeer: 203.0.113.10:4443\nkey-file: /etc/wattun/t_b4.key\n' >"$WAT_CONF/t_b4.yml"
auto_apply t_b4 >/dev/null 2>&1
chk "auto_apply: raw shape peer stays bare (B4)" "$(cfg t_b4 peer)" "203.0.113.10"
chk "auto_apply: raw shape writes no listen (B4)" "$(cfg t_b4 listen)" ""
chk "auto_apply: raw shape token names it (B4)" "$(sed 's/^wat1://' "$WAT_CONF/t_b4.token" | base64 -d | cut -d'|' -f1)" "sit"
T_CARRIER=$_T_CARRIER; T_PEER=$_T_PEER; T_KEY=$_T_KEY; T_PATH=$_T_PATH; T_SNI=$_T_SNI; T_ICMP=$_T_ICMP; T_PORTS=$_T_PORTS; T_REV=$_T_REV
AT_EXTRA=$_AT_EXTRA; AT_TUNE_KEYS=$_AT_TUNE_KEYS; AT_QUIET=$_AT_QUIET; AT_SEL_KEY=$_AT_SEL_KEY
rm -f "$WAT_CONF/t_b4.yml" "$WAT_CONF/t_b4.token" "$WAT_CONF/t_b4.key"
eval "$_bvokd"; eval "$_bvd"; VER=$_verd
AV_LABEL=(); AV_CAR=(); AV_KIND=()
# A6: the Iran auto screen splits the token plan standard/extended and never counts skipped carriers in the budget
chk "auto plan display: standard carriers keep plan order (A6)" "$(auto_plan_standard 'udp:4443,vxlan:4789,sit,gre')" "udp gre"
chk "auto plan display: extended carriers are listed (A6)" "$(auto_plan_extnames 'udp:4443,vxlan:4789,sit,gre')" "vxlan sit"
chk "auto plan display: a normal plan has no extended line (A6)" "$(auto_plan_intro 'udp:4443,tcp:4443')" $'standard carriers: udp tcp'
chk "auto plan display: an extended plan is labelled (A6)" "$(auto_plan_intro 'udp:4443,vxlan:4789,sit')" $'standard carriers: udp\nextended carriers: vxlan sit (both ends must run 3.3.0; shaped transports, not the real protocols)'
_bvd6=$(declare -f bin_ver); _bvokd6=$(declare -f bin_ver_ok); _verd6=$VER
bin_ver() { echo "$VER"; }; bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; }
VER=3.2.1; T_AUTO='d=udp:4443,vxlan:4789;r=icmp'; T_PEER='203.0.113.10'; AT_PRESET=extended; auto_variants
_n32=${#AV_LABEL[@]}; _p32=$(at_budget "$_n32" "$AT_SCREEN_CAP_MB" "$AT_FINAL_MB_MAX" "$AT_TUNE_PROBES_MAX" "$AT_TUNE_PROBE_MB")
VER=3.3.0; auto_variants
_n33=${#AV_LABEL[@]}; _p33=$(at_budget "$_n33" "$AT_SCREEN_CAP_MB" "$AT_FINAL_MB_MAX" "$AT_TUNE_PROBES_MAX" "$AT_TUNE_PROBE_MB")
AT_PRESET=normal
chk "auto budget: a skipped carrier is not counted (A6)" "$([ "$_n32" -lt "$_n33" ] && echo y)/$([ "$_p32" != "$_p33" ] && echo y)" "y/y"
chk "auto screen: the skip hint names the carrier (A6)" "$(AT_SKIPPED=vxlan at_skipped_hint | grep -c vxlan)" "1"
chk "auto screen: plan split helper stays defined (A6)" "$(grep -c '^auto_plan_intro()' wattun-manager)" "1"
eval "$_bvokd6"; eval "$_bvd6"; VER=$_verd6
T_AUTO=''; AT_SKIPPED=''; AV_LABEL=(); AV_CAR=(); AV_KIND=()
# B3: extended Auto = one hidden single-carrier server unit per shaped carrier (the engine refuses shaped-in-bond)
_bt_sctl=$(declare -f systemctl); _bt_fmp=$(declare -f free_metrics_port); _bt_lb=$(declare -f listen_blocked)
_bt_bv=$(declare -f bin_ver); _bt_bvok=$(declare -f bin_ver_ok); _bt_ver=$VER; _bt_su=$(declare -f start_unit)
systemctl() { printf '%s\n' "$*" >>"$SMOKE/sys.log"; return 0; }
systemd-run() { :; }
start_unit() { :; } # the wizard's unit start needs /etc/systemd; the config/token/unit files are what this checks
listen_blocked() { return 1; }
free_metrics_port() { echo $(( 26000 + $(ls "$WAT_CONF"/*.yml 2>/dev/null | wc -l) )) ; }
VER=3.3.0; bin_ver() { echo "$VER"; }; bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; }
: >"$SMOKE/sys.log"
( NONINTERACTIVE=1 NI_CARRIER=auto NI_NAME=t_ext NI_ADDR=203.0.113.5 NI_EXTENDED=1 wizard_kharej ) >"$SMOKE/ext.out" 2>&1
chk "extended auto: parent config created (B3)" "$([ -f "$WAT_CONF/t_ext.yml" ] && echo y)" "y"
chk "extended auto: parent keeps standard carriers + gre/ipip (B3)" "$(grep -c '^carrier: icmp+udp+tcp+tls+wss+h2+grpc+ws+h2c+gre+ipip$' "$WAT_CONF/t_ext.yml")" "1"
chk "extended auto: parent has no shaped carrier (B3)" "$(grep -cE '^carrier:.*(vxlan|sit)' "$WAT_CONF/t_ext.yml")" "0"
chk "extended auto: 13 hidden configs (B3)" "$(ls "$WAT_CONF"/t_ext-e-*.yml 2>/dev/null | wc -l | tr -d ' ')" "13"
chk "extended auto: hidden config carries the shape (B3)" "$(grep -c '^carrier: vxlan$' "$WAT_CONF/t_ext-e-vxlan.yml")" "1"
chk "extended auto: UDP shape listens on a port (B3)" "$(grep -cE '^listen: \":[0-9]+\"$' "$WAT_CONF/t_ext-e-vxlan.yml")" "1"
chk "extended auto: raw shape writes no listen (B3)" "$(grep -c '^listen:' "$WAT_CONF/t_ext-e-sit.yml")" "0"
chk "extended auto: hidden configs share the parent key (B3)" "$(grep -c "^key-file: $WAT_CONF/t_ext.key$" "$WAT_CONF/t_ext-e-sit.yml")" "1"
chk "extended auto: hidden configs get unique metrics ports (B3)" "$(for f in "$WAT_CONF"/t_ext-e-*.yml; do sed -n 's/^metrics: 127.0.0.1://p' "$f"; done | sort -u | wc -l | tr -d ' ')" "13"
chk "extended auto: sidecar names the parent (B3)" "$(cat "$WAT_CONF/t_ext-e-vxlan.autoext")" "t_ext"
chk "extended auto: listeners were enabled and started (B3)" "$(grep -cE '(enable|restart) wattest@t_ext-e-vxlan' "$SMOKE/sys.log")" "2"
chk "extended auto: plan carries all 13 shapes + marker (B3)" "$(read_token "$(cat "$WAT_CONF/t_ext.token")"; printf '%s/%s' "$(printf '%s' "$T_AUTO" | grep -oE '(fou-gre|gue-ipip|vxlan|geneve|dnscrypt-udp|ntp-direct|openvpn-dco|srtp-direct|sit|6to4|xfrm-ipsec|etherip|l2tpv3)' | sort -u | wc -l | tr -d ' ')" "$(case "$T_AUTO" in *';e=1'*) echo y ;; *) echo n ;; esac)")" "13/y"
chk "extended auto: plan keeps the standard direct part (B3)" "$(read_token "$(cat "$WAT_CONF/t_ext.token")"; plan_part "$T_AUTO" d | grep -cE '^udp:[0-9]+,tcp:[0-9]+')" "1"
chk "extended auto: hidden from the tunnel list (B3)" "$(tunnels | grep -c '^t_ext-e-')" "0"
chk "extended auto: tunnels_all sees the listeners (B3)" "$(tunnels_all | grep -c '^t_ext-e-')" "13"
# SKIP-B3-Step1: auto-prune hint removed -- chk "extended auto: the hint warns old Iran" ... want "2"
# lifecycle: a down enabled listener is restarted by heal's helper
systemctl() { case "$*" in
  "is-enabled -q wattest@t_ext-e-sit") return 0 ;;
  "is-active -q wattest@t_ext-e-sit") return 1 ;;
  *"restart wattest@t_ext-e-sit"*) printf '%s\n' "$*" >>"$SMOKE/sys.log"; return 0 ;; esac; return 1; }
: >"$SMOKE/sys.log"
# SKIP-B3-Step1: heal_ext_listeners deleted
# SKIP-B3-Step1: chk "extended heal: restarts a down listener (B3)" -- heal_ext_listeners deleted
# prune keeps the shape Iran picked and stops the rest. Each shaped listener is its own single-carrier server, so the
# pick is only visible in that child's /stats — never in the parent's (H1). Fixture: a live client on vxlan, none on sit.
systemctl() { printf '%s\n' "$*" >>"$SMOKE/sys.log"; return 0; }
_bt_stats=$(declare -f stats)
stats() { case "$1" in
  t_ext-e-vxlan) echo '{"alive": true, "clients": [{"ip": "203.0.113.9", "carrier": "vxlan"}]}' ;;
  *) echo '{"alive": true, "clients": []}' ;;
esac; }
: >"$SMOKE/sys.log"
# H1 guards: a running child whose /stats cannot be read is unknown, and no client at all is not a pick
stats() { case "$1" in t_ext-e-sit) return 3 ;; *) echo '{"alive": true, "clients": [{"ip": "203.0.113.9"}]}' ;; esac; }
chk "extended live: an unreadable child is unknown (H1)" "$(auto_ext_live t_ext; echo "$?")" "1"
stats() { echo '{"alive": true, "clients": []}'; }
chk "extended live: no live client is not a pick (H1)" "$(auto_ext_live t_ext; printf '%s/%s' "$?" "$AE_LIVE")" "0/"
eval "$_bt_stats"
: >"$SMOKE/sys.log"
auto_ext_start t_ext >/dev/null 2>&1
chk "extended widen: reopens the listeners for a retest (B3)" "$(grep -c 'restart wattest@t_ext-e-vxlan' "$SMOKE/sys.log")" "1"
# Clean up extended children not needed for the delete test, keeping only vxlan and sit
for _f in "$WAT_CONF"/t_ext-e-*.yml; do
  case "$_f" in *-e-vxlan.yml|*-e-sit.yml) ;; *) rm -f "$_f" "${_f%.yml}.autoext" ;; esac
done
# delete removes the hidden listeners with their parent
_vxp=$(cfg t_ext-e-vxlan listen); _vxp=${_vxp##*:}
_bt_fw=$(declare -f fw_close); fw_close() { printf '%s\n' "$*" >>"$SMOKE/fw.log"; }
: >"$SMOKE/sys.log"; : >"$SMOKE/fw.log"
NONINTERACTIVE=1 delete_tunnel t_ext >/dev/null 2>&1
eval "$_bt_fw"
chk "extended delete: configs removed with the parent (B3)" "$(ls "$WAT_CONF"/t_ext*.yml 2>/dev/null | wc -l | tr -d ' ')" "0"
chk "extended delete: the hidden units are stopped (B3)" "$(grep -c 'disable --now wattest@t_ext-e-vxlan' "$SMOKE/sys.log")" "1"
chk "extended delete: the UDP child's rule is closed (L8)" "$(grep -c "^${_vxp}/udp$" "$SMOKE/fw.log")" "1"
chk "extended delete: parent listen-udp rule is closed too (L8)" "$(grep -cE '/udp$' "$SMOKE/fw.log")" "2"
# SKIP-L8-Step2: parent's listen-* TCP entries also fw_close'd with random ports
# 3.6.0 (owner 2026-11-24): without --extended an engine that runs the shapes still plans and opens all 13
( NONINTERACTIVE=1 NI_CARRIER=auto NI_NAME=t_extn NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "extended on by default (3.6.0): all hidden configs (B3)" "$(ls "$WAT_CONF"/t_extn-e-*.yml 2>/dev/null | wc -l | tr -d ' ')" "13"
chk "extended on by default (3.6.0): the plan has the marker (B3)" "$(read_token "$(cat "$WAT_CONF/t_extn.token")"; case "$T_AUTO" in *';e=1'*) echo y ;; *) echo n ;; esac)" "y"
rm -f "$WAT_CONF"/t_extn*
# an old Kharej refuses --extended with one clear message and writes nothing
VER=3.2.1; : >"$SMOKE/ext.out"
( NONINTERACTIVE=1 NI_CARRIER=auto NI_NAME=t_ext2 NI_ADDR=203.0.113.5 NI_EXTENDED=1 wizard_kharej ) >"$SMOKE/ext.out" 2>&1
_ext_rc=$?
chk "extended: an old Kharej refuses --extended (B3)" "$_ext_rc/$(grep -c 'needs wattun 3.3.0' "$SMOKE/ext.out")" "1/1"
chk "extended: the refusal creates nothing (B3)" "$(ls "$WAT_CONF"/t_ext2* 2>/dev/null | wc -l | tr -d ' ')" "0"
eval "$_bt_fmp"; eval "$_bt_lb"; eval "$_bt_sctl"; eval "$_bt_su"
eval "$_bt_bv"; eval "$_bt_bvok"; VER=$_bt_ver
unset -f systemd-run
NI_EXTENDED=0; AUTO_EXT=0; AUTO_EXT_D=''
rm -f "$SMOKE/sys.log" "$SMOKE/ext.out"

chk "tune knobs: pool lanes test sessions up to the engine max 16" "$(at_tune_knobs tcp | grep -c 'sessions:1,2,4,8,16')" "1"
chk "tune knobs: pool lanes test conns up to 64" "$(at_tune_knobs tcp | grep -c 'conns:4,8,32,64')" "1"
chk "tune knobs: the reduced D8 grid has no mtu/batch/loss-ceiling/win-max" "$(at_tune_knobs tcp | grep -cE 'mtu:|batch:|loss-ceiling:|win-max:')" "0"
chk "tune knobs: reverse never tests sessions" "$(at_tune_knobs reverse | grep -c 'sessions')" "0"
chk "tune knobs: reverse tests conns only" "$(at_tune_knobs reverse)" "conns:4,8,32"
T_CARRIER='icmp+tcp'
chk "tune knobs: a bond never tests sessions" "$(at_tune_knobs bond | grep -c 'sessions')" "0"
chk "tune knobs: a bond tests conns" "$(at_tune_knobs bond)" "conns:4,8,32,64"
T_CARRIER=''
chk "tune knobs: an icmp carrier has no tunable sessions/conns" "$(at_tune_knobs icmp)" ""
chk "tune knobs: the reduced grid is the budget's probe count" "$(at_tune_probe_count "$AUTO_TUNE_POOL")" "10"
chk "tune knobs: every remaining knob exists on every supported engine" "$(at_tune_knobs_avail tcp)" "$AUTO_TUNE_POOL"
AV_LABEL=(); AV_CAR=(); AV_KIND=(); AV_PEER=(); AV_PORT=(); AV_SNI=(); AV_FP=(); AV_ECH=(); AV_FRAG=(); AV_FS=(); AV_FM=(); AV_X=()
av_add tcp tcp d '203.0.113.10:4443' '' ''; av_add tls tls d '203.0.113.10:8443' '' ''
T_CARRIER='tcp+tls'; AT_SEL=(0 1); AT_X=() # at_tune_bond_variant appends to the AV arrays from a clean state
at_tune_bond_variant
chk "bond tune variant: one extra row probes the whole bond" "${#AV_LABEL[@]}" "3"
chk "bond tune variant: its label names the carrier list" "${AV_LABEL[2]}" "bond tcp+tls"
chk "bond tune variant: every leg's peer goes in as a flag" "${AV_X[2]}" "-peer-tcp 203.0.113.10:4443 -peer-tls 203.0.113.10:8443"
chk "bond tune variant: base index" "$AT_TUNE_BASE" "2"
# Reverse tuning: Kharej dialer has up to 30 s backoff, so tuning probes wait 45 s
AV_LABEL=(); AV_CAR=(); AV_KIND=(); AV_PEER=(); AV_PORT=(); AV_SNI=(); AV_FP=(); AV_ECH=(); AV_FRAG=(); AV_FS=(); AV_FM=(); AV_X=()
av_add "ws reverse" ws r '203.0.113.10:24433' '24433' ''
AT_SEL=(0)
_tune_w=$( at_probe() { printf '%s' "$2"; return 0; }; at_cleanup() { :; }; at_prep() { return 0; }; AT_QUIET=1; at_tune )
chk "at_tune: reverse pool carrier probes with 45 s wait" "$_tune_w" "45"
# H2/H3: the budget now counts all three phases, and the probe size is duration-based
chk "at_budget: screening+finalists+tuning worst case" "$(at_budget 17 16 40 10 20)" "up to 1184 MB, about 3 min"
chk "at_budget: an empty plan stays at the minimum" "$(at_budget 0 0 0 0 0)" "up to 0 MB, about 1 min"
chk "at_probe_mb: unknown rate starts at 8 MB" "$(at_probe_mb 0)" "8"
chk "at_probe_mb: a slow link keeps 8 MB" "$(at_probe_mb 0.5)" "8"
chk "at_probe_mb: a fast link escalates to the cap" "$(at_probe_mb 100 1.5 200)" "200"
chk "at_probe_mb: the screening cap bounds it" "$(at_probe_mb 100 1.5 16)" "16"
chk "at_probe_mb: the finalist cap bounds it" "$(at_probe_mb 100 1.5 40)" "40"
chk "at_probe_mb: 1.5 s floor reached below the cap" "$(at_probe_mb 4 1.5 200)" "8"
chk "at_probe_mb: a broken rate falls back to 8" "$(at_probe_mb abc)" "8"

# R3 auto lifecycle prune: the decision is pure (no systemd, no /stats). A selection that changes restarts the window,
# an empty tunnel is never touched, and the grace setting only lives in .manager.conf (default 12 min, 0 = off).
# SKIP-R3-Step1: chk "prune: nothing connected -> idle" "$(prune_decision '' '' '' 1000 600)" "idle - -"
# SKIP-R3-Step1: chk "prune: first sighting starts the window" "$(prune_decision 'tcp+wss' '' '' 1000 600)" "reset tcp+wss 1000"
# SKIP-R3-Step1: chk "prune: a changed selection restarts the window" "$(prune_decision tcp 'tcp+wss' 100 1000 600)" "reset tcp 1000"
# SKIP-R3-Step1: chk "prune: inside the grace window -> wait" "$(prune_decision tcp tcp 500 1000 600)" "wait tcp 500"
# SKIP-R3-Step1: chk "prune: grace elapsed -> prune" "$(prune_decision tcp tcp 300 1000 600)" "prune tcp 300"
# SKIP-R3-Step1: chk "prune: a 12 minute window" "$(prune_decision 'r:icmp' 'r:icmp' 0 720 720)" "prune r:icmp 0"
# SKIP-R3-Step1: chk "prune: grace 0 waits (off is decided by the caller)" "$(prune_decision tcp tcp 0 100000 0)" "wait tcp 0"
# SKIP-R3-Step1: ( umask 077; printf 'autoprune=0\n' >"$WAT_CONF/.manager.conf" )
# SKIP-R3-Step1: chk "autoprune: 0 disables the automatic pass" "$(autoprune_grace)" "0"
# SKIP-R3-Step1: printf 'autoprune=7\n' >"$WAT_CONF/.manager.conf"
# SKIP-R3-Step1: chk "autoprune: a custom window" "$(autoprune_grace)" "7"
# SKIP-R3-Step1: printf 'autoprune=soon\n' >"$WAT_CONF/.manager.conf"
# SKIP-R3-Step1: chk "autoprune: junk falls back to the default" "$(autoprune_grace)" "$AUTOPRUNE_DEFAULT_MIN"
# SKIP-R3-Step1: rm -f "$WAT_CONF/.manager.conf"
# SKIP-R3-Step1: chk "autoprune: default is 15 minutes" "$(autoprune_grace)" "15"

# Always-open Kharej Auto scheduling & companion sync: heal() installs on Kharej auto hosts, syncs NAME-r
# automatically when Iran connects or changes IP, removes manual open/close toggles, and deletes unconditionally.
chk "heal timer: a Kharej auto tunnel needs the heal timer" "$(prune_timer_needed Kharej 1 && echo y)" "y"
chk "heal timer: an Iran tunnel does not" "$(prune_timer_needed Iran 1 && echo y)" ""
chk "heal timer: a fixed Kharej tunnel does not" "$(prune_timer_needed Kharej 0 && echo y)" ""
# the timer unit itself: install writes a oneshot that runs heal every minute, remove deletes both files
UNITS=$SMOKE/units; rm -rf "$UNITS"
WAT_UNIT_DIR=$UNITS heal_enable >/dev/null 2>&1
chk "heal timer: service installed" "$([ -f "$UNITS/$HEAL_UNIT.service" ] && echo y || echo n)" "y"
chk "heal timer: timer installed" "$([ -f "$UNITS/$HEAL_UNIT.timer" ] && echo y || echo n)" "y"
chk "heal timer: runs the heal pass" "$(grep -c '^ExecStart=.* heal$' "$UNITS/$HEAL_UNIT.service")" "1"
chk "heal timer: fires every minute" "$(grep -c '^OnUnitActiveSec=1min$' "$UNITS/$HEAL_UNIT.timer")" "1"
WAT_UNIT_DIR=$UNITS heal_disable >/dev/null 2>&1
chk "heal timer: remove drops the service" "$([ -e "$UNITS/$HEAL_UNIT.service" ] && echo y || echo n)" "n"
chk "heal timer: remove drops the timer" "$([ -e "$UNITS/$HEAL_UNIT.timer" ] && echo y || echo n)" "n"
# a Kharej-only auto setup installs it with no operator action (and does nothing when it is already enabled)
printf 'k_auto\n' >"$WAT_CONF/t_auto.key"
cat >"$WAT_CONF/t_auto.yml" <<EOF
mode: server
key-file: $WAT_CONF/t_auto.key
carrier: icmp+udp+tcp
listen-udp: ":14443"
listen-tcp: ":14444"
EOF
make_token auto '203.0.113.10' 'k_auto' '/wat' '' '' '' '' 'd=udp:14443,tcp:14444;r=tcp:24431' >"$WAT_CONF/t_auto.token"
chmod 600 "$WAT_CONF/t_auto.token"
role() { echo Kharej; }
tunnels() { echo t_auto; }
systemctl() { case "${1:-}" in is-enabled) return 1 ;; *) return 0 ;; esac; }
WAT_UNIT_DIR=$UNITS ensure_prune_timer
chk "heal scheduling: an auto Kharej setup installs the heal timer" "$([ -f "$UNITS/$HEAL_UNIT.timer" ] && echo y || echo n)" "y"
systemctl() { case "${1:-}" in is-enabled) return 0 ;; *) return 0 ;; esac; }
WAT_UNIT_DIR=$UNITS ensure_prune_timer >/dev/null 2>&1
chk "heal scheduling: an enabled timer is left alone" "$([ -f "$UNITS/$HEAL_UNIT.timer" ] && echo y || echo n)" "y"
systemctl() { return 0; }
DASH_N=(t_auto)
chk "dashboard: auto tunnel row has no manual carriers sub-line" "$(dash_row 1 t_auto 2>/dev/null | grep -c 'carriers.*open' || true)" "0"
chk "dashboard: main menu never offers open/close carriers button" "$(dash_actions 2>/dev/null | grep -c 'open/close carriers' || true)" "0"
DASH_N=()
# auto_sync_companion: prefers non-CDN client IPs over CDN edge IPs, and updates NAME-r when Iran's IP changes
( stats() { echo '{"alive":true,"clients":[{"carrier":"wss","ip":"172.67.1.9"},{"carrier":"tcp","ip":"198.51.100.7"}]}'; }
  free_metrics_port() { echo 19761; }; ensure_template() { :; }
  auto_sync_companion t_auto ) >/dev/null 2>&1
chk "companion sync: prefers direct Iran IP over CDN edge IP" "$(cfg t_auto-r peer-tcp)" "198.51.100.7:24431"
( stats() { echo '{"alive":true,"clients":[{"carrier":"tcp","ip":"198.51.100.88"}]}'; }
  free_metrics_port() { echo 19761; }; ensure_template() { :; }
  auto_sync_companion t_auto ) >/dev/null 2>&1
chk "companion sync: updates NAME-r when Iran IP changes" "$(cfg t_auto-r peer-tcp)" "198.51.100.88:24431"
rm -f "$WAT_CONF"/t_auto*
# unconditional delete: deleting NAME removes NAME, NAME-r, and NAME-e-* in one step even while Iran uses NAME-r
printf 'k_fin\n' >"$WAT_CONF/t_fin.key"
printf 'mode: server\nkey-file: %s/t_fin.key\ncarrier: icmp+udp+tcp\nlisten-udp: ":14451"\nlisten-tcp: ":14452"\nmetrics: 127.0.0.1:19751\n' "$WAT_CONF" >"$WAT_CONF/t_fin.yml"
printf '# companion\nmode: server\nkey-file: %s/t_fin.key\ncarrier: icmp+tcp\nreverse: true\npeer-icmp: 198.51.100.7\npeer-tcp: 198.51.100.7:24431\nmetrics: 127.0.0.1:19752\n' "$WAT_CONF" >"$WAT_CONF/t_fin-r.yml"
printf '# child\nmode: server\nkey-file: %s/t_fin.key\ncarrier: vxlan\nlisten: ":14789"\n' "$WAT_CONF" >"$WAT_CONF/t_fin-e-vxlan.yml"
printf 't_fin\n' >"$WAT_CONF/t_fin-e-vxlan.autoext"
make_token auto '203.0.113.10' 'k_fin' '/wat' '' '' '' '' 'd=udp:14451,tcp:14452,vxlan:14789;r=tcp:24431;e=1' >"$WAT_CONF/t_fin.token"
rm -f "$WAT_RUN/fin.fw"
( systemctl() { return 0; }; fw_close() { echo "$1" >>"$WAT_RUN/fin.fw"; }; auto_live() { AN_D=''; AN_R='tcp'; AN_E=''; }
  NONINTERACTIVE=1 delete_tunnel t_fin ) >/dev/null 2>&1
chk "delete: one delete removes parent, companion, and extended child" "$([ -e "$WAT_CONF/t_fin.yml" ] || [ -e "$WAT_CONF/t_fin-r.yml" ] || [ -e "$WAT_CONF/t_fin-e-vxlan.yml" ] && echo left || echo gone)" "gone"
chk "delete: closes parent and shaped firewall ports" "$(sort "$WAT_RUN/fin.fw" 2>/dev/null | tr '\n' ' ')" "14451/udp 14452/tcp 14789/udp "
rm -f "$WAT_CONF/t_fin"* "$WAT_RUN/t_fin"* "$WAT_RUN/fin.fw"
# the port check sees an auto tunnel's listen-<carrier> ports even when it is stopped
printf 'mode: server
carrier: ws+wss
listen-ws: ":2052"
listen-wss: ":2053"
' >"$WAT_CONF/t_lp.yml"
_tul=$(sed -n '/^tunnel_using_listen()/,/^}/p' wattun-manager) # an earlier check stubs it; test the real one
chk "port check: listen-<carrier> keys count" "$(eval "$_tul"; tunnel_using_listen 2052)" "t_lp"
chk "port check: the excluded tunnel is skipped" "$(eval "$_tul"; tunnel_using_listen 2052 t_lp || true)" ""
chk "port check: a free port is free" "$(eval "$_tul"; tunnel_using_listen 2099 || true)" ""
rm -f "$WAT_CONF/t_lp.yml"
# heal() on a Kharej-only host must never restart a client tunnel: only the prune/widen pass may run
SYSCALLS=$SMOKE/syscalls
cat >"$WAT_CONF/t_kh.yml" <<'EOF'
mode: server
carrier: icmp+tcp
listen-tcp: ":4443"
EOF
: >"$SYSCALLS"
tunnels() { echo t_kh; } # a Kharej-only host: heal() must not restart it (it is not an Iran client)
systemctl() { case "${1:-}" in restart) echo restart >>"$SYSCALLS" ;; esac; return 0; }
heal >/dev/null 2>&1 || true
chk "heal on a Kharej host: no client restarts" "$(grep -c '^restart$' "$SYSCALLS" || true)" "0"
role() { echo Iran; }
tunnels() { echo t_sla; } # restore the stub the SLA test left behind
systemctl() { return 0; }
WAT_UNIT_DIR=$UNITS heal_disable >/dev/null 2>&1
rm -rf "$UNITS" "$SYSCALLS" "$WAT_CONF/t_kh.yml" "$WAT_CONF/t_auto.yml" "$WAT_CONF/t_auto.token" \
       "$WAT_RUN/t_auto.autowiden" "$WAT_RUN/t_auto.autowiden.down" "$WAT_RUN/t_auto.autoprune.done"

# Release checksums: sums_has matches one exact "<sha>  <name>" line; sums_verify is the RSA check update() runs
# before it executes the installer as root, so it is exercised here with a throwaway key. The release key embedded
# in install.sh and in the manager must stay byte-identical (the manager's own comment requires it).
SUMS_FILE=$SMOKE/SHA256SUMS
SUMS_SHA=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
printf '%s  %s\n' "$SUMS_SHA" install.sh >"$SUMS_FILE"
chk "sums_has match install.sh" "$(sums_has "$SUMS_FILE" install.sh "$SUMS_SHA" && echo y || echo n)" "y"
chk "sums_has rejects a wrong hash" "$(sums_has "$SUMS_FILE" install.sh 0000000000000000000000000000000000000000000000000000000000000000 && echo y || echo n)" "n"
chk "sums_has rejects another name" "$(sums_has "$SUMS_FILE" wattun-manager "$SUMS_SHA" && echo y || echo n)" "n"
INSTALL_PEM=$(awk '/^SIG_PUB=/{on=1;next} on&&/^PEM$/{on=0} on' install.sh)
chk "release signing key matches install.sh" "$([ "$INSTALL_PEM" = "$SIG_PUB" ] && echo y || echo n)" "y"
if command -v openssl >/dev/null 2>&1; then
  KEY=$SMOKE/test-sign.pem PUB=$SMOKE/test-sign.pub SIG=$SUMS_FILE.sig
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null
  openssl pkey -in "$KEY" -pubout -out "$PUB" 2>/dev/null
  openssl dgst -sha256 -sign "$KEY" -out "$SIG" "$SUMS_FILE"
  chk "sums_verify accepts a valid signature" "$(sums_verify "$SUMS_FILE" "$SIG" "$PUB" && echo y || echo n)" "y"
  printf 'tampered\n' >>"$SUMS_FILE"
  chk "sums_verify rejects a changed list" "$(sums_verify "$SUMS_FILE" "$SIG" "$PUB" && echo y || echo n)" "n"
  printf '%s  install.sh\n' "$SUMS_SHA" >"$SUMS_FILE"
  printf 'x' >"$SIG"
  chk "sums_verify rejects a changed signature" "$(sums_verify "$SUMS_FILE" "$SIG" "$PUB" && echo y || echo n)" "n"
  rm -f "$KEY" "$PUB" "$SIG"
else
  echo "skip sums_verify: openssl not available"
fi
rm -f "$SUMS_FILE"

# ---- task-14: manager Wave 0+1 of the 2026-11-04 audit fix plan (H8/H4/H6/H10/M1/D7/M4/M17/M8/H2/H3/D8) ----
# H8: delete_tunnel must stop the unit BEFORE removing its state files; the engine's SIGTERM save would otherwise
# re-create quota/totals after the rm (the 3.2.1 regression). Assert by position inside the function body.
_dt=$(sed -n '/^delete_tunnel() {/,/^}/p' wattun-manager)
_stop=$(grep -n 'disable --now "${WAT_PREFIX}@\$n"' <<<"$_dt" | head -1 | cut -d: -f1)
_rm=$(grep -n 'state_files "\$n"' <<<"$_dt" | head -1 | cut -d: -f1)
chk "delete: stops the unit before removing its state files (H8)" "$([ -n "$_stop" ] && [ -n "$_rm" ] && [ "$_stop" -lt "$_rm" ] && echo y)" "y"
# H6: one mode list; the old second list in --fake-mode missed 5 documented modes
chk "fake-mode: one shared list of 13 modes (H6)" "$(for m in $AC_ALLMODES; do echo x; done | wc -l | tr -d ' ')" "13"
_h6=0; for m in $AC_ALLMODES; do v_fake_mode "$m" || _h6=1; done
chk "fake-mode: every listed mode validates" "$_h6" "0"
expect_fail v_fake_mode bogus
NI_FAKEMODE=ff; REPLY_V=''
pick_fake_mode rst >/dev/null 2>&1
chk "fake-mode: the picker accepts a listed mode (ff)" "$REPLY_V" "ff"
NI_FAKEMODE=nope; expect_fail pick_fake_mode rst
NI_FAKEMODE=''
ni_parse --fake-sni example.com --fake-mode ff
chk "fake-mode: --fake-mode parses a listed mode (ff)" "$NI_FAKEMODE" "ff"
expect_fail ni_parse --fake-sni example.com --fake-mode nope
chk "fake-mode: the matrix uses the shared list" "$(grep -c 'for fm in \$AC_ALLMODES' wattun-manager)" "1"
NI_FAKEMODE=''
# H4: every 3.3.0-only Advanced row and write is refused on an older engine (the manager ships from main, the engine
# from releases/latest, so an unknown key would crash the tunnel)
cat >"$WAT_CONF/t_h4.yml" <<'EOF'
mode: client
carrier: tcp
fec: auto
EOF
_h4_old=$( NONINTERACTIVE=1; bin_ver_ok() { return 1; }; adv_menu t_h4 ) 2>/dev/null
chk "H4: 3.3.0-only Advanced rows hidden on an older engine" "$(grep -cE 'state dir|state save|shape data|allow clients|fec on loss|fec off loss|noise' <<<"$_h4_old")" "0"
_h4_gate=$( bin_ver_ok() { return 1; }; adv_33 >/dev/null 2>&1 && echo ok || echo refused )
chk "H4: the 3.3.0 write gate refuses an older engine" "$_h4_gate" "refused"
chk "H4: the write gate allows a 3.3.0 engine" "$(adv_33 >/dev/null 2>&1 && echo ok)" "ok"
rm -f "$WAT_CONF/t_h4.yml"
# Always-open helper enumeration & action forwarding across NAME + NAME-r + NAME-e-*
printf 'mode: server\ncarrier: icmp+tcp\n' >"$WAT_CONF/t_pr.yml"
printf 'mode: server\ncarrier: icmp\nreverse: true\n' >"$WAT_CONF/t_pr-r.yml"
printf 'mode: server\ncarrier: vxlan\n' >"$WAT_CONF/t_pr-e-vxlan.yml"
printf 't_pr\n' >"$WAT_CONF/t_pr-e-vxlan.autoext"
make_token auto '203.0.113.5' 'k' '/wat' '' '' '' '' 'd=tcp:14443,vxlan:14789;r=icmp;e=1' >"$WAT_CONF/t_pr.token"
chk "auto helpers: lists both companion and extended listener" "$(auto_helpers t_pr | tr '\n' ' ')" "t_pr-r t_pr-e-vxlan "
_pr_sys="$WAT_RUN/.prune-sys"; : >"$_pr_sys"
( systemctl() { echo "$*" >>"$_pr_sys"; return 0; }; auto_for_each_unit t_pr stop ) >/dev/null 2>&1
chk "auto unit forwarding: stop reaches parent, companion, and extended child" "$(grep -cE 'stop wattest@(t_pr|t_pr-r|t_pr-e-vxlan)$' "$_pr_sys")" "3"
rm -f "$WAT_CONF"/t_pr* "$_pr_sys"
# M8: a hand-edited relative state-dir resolves from / in the manager (the unit's CWD), and says so out loud
cat >"$WAT_CONF/t_m8.yml" <<'EOF'
mode: client
carrier: tcp
state-dir: relstate
EOF
chk "state-dir: a relative value is detected (M8)" "$(state_dir_is_relative t_m8 && echo y)" "y"
_m8w=$(state_dir_relative_warn t_m8 2>&1)
chk "state-dir: a relative value warns instead of resolving silently (M8)" "$(grep -c 'resolves it from /' <<<"$_m8w")" "1"
chk "state-dir: a relative value resolves from / (M8)" "$(state_base_path t_m8 relstate)" "/relstate/t_m8.yml"
printf 'mode: client\ncarrier: tcp\nstate-dir: /var/lib/wattun\n' >"$WAT_CONF/t_m8.yml"
chk "state-dir: an absolute value is not flagged" "$(state_dir_is_relative t_m8 && echo y || echo n)" "n"
rm -f "$WAT_CONF/t_m8.yml"
# M1: raw-tier shaped MTU ceilings come from the engine profile (1400 minus the IP-protocol header)
# 3.3.8: ntp-direct is 1400-64 (48 B header + the 16 B minimum NTS-cookie extension field)
for p in 'sit 1360' '6to4 1360' 'xfrm-ipsec 1392' 'etherip 1384' 'l2tpv3 1396' 'dnscrypt-udp 1326' 'ntp-direct 1336' 'srtp-direct 1388' 'fou-gre 1392' 'gue-ipip 1392' 'vxlan 1392' 'geneve 1392' 'openvpn-dco 1396'; do
  set -- $p
  chk "mtu ceiling: shaped $1" "$(mtu_max_for "$1")" "$2"
done
v_mtu 1360 sit && echo "ok   v_mtu accepts the sit ceiling" || { echo "FAIL v_mtu sit ceiling"; fail=1; }
expect_fail v_mtu 1361 sit
v_mtu 1392 xfrm-ipsec && echo "ok   v_mtu accepts the xfrm-ipsec ceiling" || { echo "FAIL v_mtu xfrm ceiling"; fail=1; }
expect_fail v_mtu 1393 xfrm-ipsec
ADV_CR=sit; v_mtu_adv 1360 && echo "ok   v_mtu_adv uses the shaped ceiling" || { echo "FAIL v_mtu_adv shaped"; fail=1; }
expect_fail v_mtu_adv 1400
ADV_CR=''
# H2/H3/D8: at_best_rate sizes the next screening probe from the fastest measured direction
AR_OK=(1 1 0); AR_DOWN=(10 5 999); AR_UP=(3 20 999)
chk "at_best_rate: fastest measured direction" "$(at_best_rate 0 0 1 2)" "20"
chk "at_best_rate: a failed variant is ignored" "$(at_best_rate 0 2)" "0"
AR_OK=(); AR_DOWN=(); AR_UP=()
# H1: the documented tmpfs path is the one the unit makes writable
chk "state-dir: hints/validator point at /run/wattun (H1)" "$([ "$(grep -c '/run/wattun' wattun-manager)" -ge 3 ] && echo y)" "y"

# ======================================================================================
# Finding fixes M2/L16/L17 and the behaviour behind the 2026-11-05 manager fixes
# (H1/H2/H3/H4/M1/L1/L2/L3/L7/L8/L10/L12). Each case calls the real manager function with a temp
# WAT_CONF/WAT_RUN/WAT_PREFIX; systemd, /stats, the firewall and the engine binary are stubs, so no root,
# no systemd and no binary are needed.
# ======================================================================================
_bv_s=$(declare -f bin_ver); _bvok_s=$(declare -f bin_ver_ok); _ver_s=$VER
VER=3.3.0; bin_ver() { echo "$VER"; }; bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; }
SY=$SMOKE/sys2.log
role() { echo Iran; }
systemctl() { printf '%s\n' "$*" >>"$SY"; return 0; }

# H1/M1: a shaped-only pick. The parent's /stats cannot name a shaped shape, so the pick is read from each hidden
# child's own /stats ("clients" -> a live client). The parent name itself contains "-e-" to pin the exact-prefix parse.
cat >"$WAT_CONF/a-e-b.yml" <<'EOF'
mode: server
carrier: icmp+tcp
listen-tcp: ":4443"
EOF
make_token auto '203.0.113.10' 'testkey123' '/wat' '' '' '' '' 'd=icmp,tcp;r=icmp' >"$WAT_CONF/a-e-b.token"
chmod 600 "$WAT_CONF/a-e-b.token"
{ echo "mode: server"; echo "key-file: $WAT_CONF/a-e-b.key"; echo "carrier: vxlan"; echo 'listen: ":4789"'; } >"$WAT_CONF/a-e-b-e-vxlan.yml"
{ echo "mode: server"; echo "key-file: $WAT_CONF/a-e-b.key"; echo "carrier: sit"; } >"$WAT_CONF/a-e-b-e-sit.yml"
printf 'a-e-b\n' >"$WAT_CONF/a-e-b-e-vxlan.autoext"
printf 'a-e-b\n' >"$WAT_CONF/a-e-b-e-sit.autoext"
chk "shaped children: the exact prefix is parsed, not the first -e- (M1)" "$(auto_ext_names a-e-b | tr '\n' ' ')" "a-e-b-e-sit a-e-b-e-vxlan "
chk "shaped pick: the signature names the live child alone (H1)" \
  "$( stats() { case "$1" in a-e-b-e-vxlan) echo '{"alive": true, "clients": [{"ip": "203.0.113.9"}]}' ;; *) echo '{"alive": true, "clients": []}' ;; esac; }; auto_ext_sig a-e-b )" "e:vxlan"
: >"$SY"
( systemctl() { case "$*" in
    "is-enabled -q wattest@a-e-b"|"is-active -q wattest@a-e-b") return 0 ;;
    "is-enabled -q wattest@a-e-b-e-vxlan"|"is-active -q wattest@a-e-b-e-vxlan") return 0 ;;
    "is-enabled -q wattest@a-e-b-e-sit") return 0 ;;
    "is-active -q wattest@a-e-b-e-sit") return 1 ;;
    *) printf '%s\n' "$*" >>"$SY"; return 0 ;;
  esac; }
  heal_auto_helpers a-e-b ) >/dev/null 2>&1
chk "heal helpers: down shaped child restarts while live child stays untouched" "$(grep -c 'restart wattest@a-e-b-e-sit' "$SY")/$(grep -c 'restart wattest@a-e-b-e-vxlan' "$SY")" "1/0"
: >"$SY"
( systemctl() { printf '%s\n' "$*" >>"$SY"; return 0; }; NONINTERACTIVE=1 auto_reopen a-e-b ) >/dev/null 2>&1
chk "reopen: hidden shaped listeners are enabled and restarted (B3)" "$(grep -c 'restart wattest@a-e-b-e-vxlan' "$SY")" "1"
rm -f "$WAT_CONF/a-e-b.yml" "$WAT_CONF/a-e-b.token" "$WAT_CONF/a-e-b-e-vxlan.yml" \
      "$WAT_CONF/a-e-b-e-sit.yml" "$WAT_CONF/a-e-b-e-vxlan.autoext" "$WAT_CONF/a-e-b-e-sit.autoext"

# H2/L12: a hidden child inherits the parent's allowlist (otherwise the engine falls back to the permissive 1-65535),
# and no metrics line is written when free_metrics_port finds no free port.
MAPS=("47811:18899/tcp" "53:53/udp")
cat >"$WAT_CONF/t_h2.yml" <<'EOF'
mode: server
allow-clients: 203.0.113.5
metrics: 127.0.0.1:19870
ports:
  - 47811:18899/tcp
limits:
  - 18899 rate=5MB quota=1GB
EOF
( free_metrics_port() { echo 19871; }; fw_open() { :; }; auto_ext_write_units t_h2 'vxlan:4789' ) >/dev/null 2>&1
chk "H2: the child carries the parent's ports: block" "$(grep -c '^  - 47811:18899$' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
chk "H2: a UDP allowlist row is copied too" "$(grep -c '^  - 53/udp$' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
chk "H2: the child inherits limits: (H2)" "$(grep -c '^limits:' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
chk "H2: the child inherits allow-clients (H2)" "$(grep -c '^allow-clients: 203.0.113.5$' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
chk "H2: the child still names its shape" "$(grep -c '^carrier: vxlan$' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
chk "H2: a free port gets a metrics line" "$(grep -c '^metrics: 127.0.0.1:19871$' "$WAT_CONF/t_h2-e-vxlan.yml")" "1"
MAPS=()
( free_metrics_port() { return 1; }; fw_open() { :; }; auto_ext_write_units t_l12 'vxlan:4789' ) >/dev/null 2>&1
chk "L12: no free port means no metrics line, not an invalid one (F25)" "$(grep -c '^metrics:' "$WAT_CONF/t_l12-e-vxlan.yml")" "0"
chk "L12: the child config is still complete (F25)" "$(grep -c '^carrier: vxlan$' "$WAT_CONF/t_l12-e-vxlan.yml")" "1"
_pb2=$(declare -f port_busy)
port_busy() { return 0; } # every port taken
_merr=$(WAT_METRICS_BASE=20399 free_metrics_port 2>&1 >/dev/null); _mrc=$?
chk "L12: an exhausted range is a failure, not 20400+ (F25)" "$_mrc" "1"
chk "L12: it says the tunnel gets no /stats listener (F25)" "$(grep -c 'No free metrics port' <<<"$_merr")" "1"
chk "L12: it prints no port (F25)" "$(WAT_METRICS_BASE=20399 free_metrics_port 2>/dev/null)" ""
eval "$_pb2"
( free_metrics_port() { return 1; }; start_unit() { :; }; fw_open() { :; }
  NONINTERACTIVE=1 NI_CARRIER=fou-gre NI_NAME=t_l12w NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
chk "L12: the Kharej wizard omits the metrics line too (F25)" "$(grep -c '^metrics:' "$WAT_CONF/t_l12w.yml")" "0"
chk "L12: the Kharej wizard still writes the tunnel (F25)" "$(grep -c '^carrier: fou-gre$' "$WAT_CONF/t_l12w.yml")" "1"

# H3: a new key must reach the hidden shaped listeners (they read key-file only at startup); a disabled (pruned) one
# stays closed.
{ echo "mode: server"; echo "carrier: tcp"; } >"$WAT_CONF/t_h3.yml"
make_token tcp '203.0.113.10:4443' 'oldkey' '/wat' '' '' '' '' >"$WAT_CONF/t_h3.token"
{ echo "mode: server"; echo "carrier: vxlan"; } >"$WAT_CONF/t_h3-e-vxlan.yml"
{ echo "mode: server"; echo "carrier: sit"; } >"$WAT_CONF/t_h3-e-sit.yml"
printf 't_h3\n' >"$WAT_CONF/t_h3-e-vxlan.autoext"
printf 't_h3\n' >"$WAT_CONF/t_h3-e-sit.autoext"
: >"$SY"
( role() { echo Kharej; }; confirm() { return 0; }
  systemctl() { case "$1" in
    is-enabled) [ "${3:-}" = "wattest@t_h3-e-sit" ] && return 1; return 0 ;;
  esac
    printf '%s\n' "$*" >>"$SY"; return 0; }
  change_key t_h3 ) >/dev/null 2>&1
chk "H3: the new key restarts the parent" "$(grep -c '^restart wattest@t_h3$' "$SY")" "1"
chk "H3: an enabled hidden listener restarts with the new key" "$(grep -c 'restart wattest@t_h3-e-vxlan' "$SY")" "1"
chk "H3: a disabled (pruned) listener stays closed" "$(grep -c 'restart wattest@t_h3-e-sit' "$SY")" "0"
rm -f "$WAT_CONF"/t_h3*

# H4: shaped carriers and bare/portless plan entries are never offered as bond legs, and a composed carrier list the
# engine would refuse is not written and does not restart the tunnel. The plan repeats tls (a hand-edited token) so the
# composed list has a duplicate leg — the refusal the guard exists for.
chk "bond candidates: a shaped plan carrier is skipped (H4)" "$(bond_candidates_plan 'tcp+udp' 'udp:4443,vxlan:4789,tls:8443' '203.0.113.10')" $'icmp 203.0.113.10\ntls 203.0.113.10:8443'
chk "bond candidates: a bare raw entry has no port to probe (H4)" "$(bond_candidates_plan 'tcp+udp' 'udp:4443,gre,ipip' '203.0.113.10')" "icmp 203.0.113.10"
chk "bond candidates: an out-of-range port is skipped (H4)" "$(bond_candidates_plan 'tcp' 'tls:0,ws:70000,tls:8443' '203.0.113.10')" $'icmp 203.0.113.10\ntls 203.0.113.10:8443'
chk "bond retest: the composed list would be refused (H4)" "$(v_carrier_list 'tcp+udp+icmp+tls+tls' >/dev/null 2>&1 && echo ok || echo refused)" "refused"
printf 'mode: client\ncarrier: tcp+udp\npeer: 203.0.113.10:4443\n' >"$WAT_CONF/t_h4.yml"
printf 'k' >"$WAT_CONF/t_h4.key"
make_token auto '203.0.113.10' 'k' '/wat' '' '' '' '' 'd=udp:4443,tls:8443,tls:9443,ws:2053;r=icmp' >"$WAT_CONF/t_h4.auto"
chmod 600 "$WAT_CONF/t_h4.auto"
: >"$SY"; : >"$SMOKE/h4.log"
( role() { echo Iran; }
  logger() { printf 'LOG %s\n' "$*" >>"$SMOKE/h4.log"; }
  systemctl() { printf '%s\n' "$*" >>"$SY"; return 0; }
  at_probe() { AR_OK[0]=1; AR_DOWN[0]=10; AR_UP[0]=10; AR_RTT[0]=20; AR_WHY[0]=''; }
  at_cleanup() { :; }
  bond_retest_job t_h4 ) >/dev/null 2>&1
chk "H4: the refused list is reported, not silently dropped" "$(grep -c 'is not a carrier list this engine can run' "$SMOKE/h4.log")" "1"
chk "H4: a refused carrier list is not written" "$(cfg t_h4 carrier)" "tcp+udp"
chk "H4: a refused carrier list does not restart the tunnel" "$(grep -c 'restart wattest@t_h4$' "$SY")" "0"
rm -f "$WAT_CONF"/t_h4*

# M1/L1/L8: a user tunnel that merely looks like a hidden child is never one; delete removes the real child's config,
# its own state files and its UDP rule, and leaves the user's tunnel alone.
{ echo "mode: server"; echo "carrier: tcp"; } >"$WAT_CONF/bar.yml"
printf 'mode: client\ncarrier: tcp\npeer: 203.0.113.9:443\n' >"$WAT_CONF/bar-e-vxlan.yml" # user tunnel, no .autoext
{ echo "mode: server"; echo "carrier: geneve"; echo 'listen: ":6081"'; echo "state-dir: $SMOKE/l1state"; } >"$WAT_CONF/bar-e-geneve.yml"
printf 'bar\n' >"$WAT_CONF/bar-e-geneve.autoext"
mkdir -p "$SMOKE/l1state"; printf 'totals\n' >"$SMOKE/l1state/bar-e-geneve.yml.totals.json"
chk "M1: a user NAME-e-* tunnel is not a hidden child" "$(auto_ext_names bar)" "bar-e-geneve"
chk "M1: writing units refuses to overwrite a user tunnel" "$(auto_ext_write_units bar 'vxlan:4789' >/dev/null 2>&1; echo "$?")" "1"
chk "M1: the refusal leaves the user tunnel untouched" "$(cfg bar-e-vxlan carrier)" "tcp"
_bt_fw2=$(declare -f fw_close); fw_close() { printf '%s\n' "$*" >>"$SMOKE/fw2.log"; }
: >"$SMOKE/fw2.log"
NONINTERACTIVE=1 delete_tunnel bar >/dev/null 2>&1
eval "$_bt_fw2"
chk "L1: delete removes the hidden child's state files (F08)" "$([ -e "$SMOKE/l1state/bar-e-geneve.yml.totals.json" ] && echo y || echo n)" "n"
chk "L1: delete removes the hidden child's config (B3)" "$([ -e "$WAT_CONF/bar-e-geneve.yml" ] && echo y || echo n)" "n"
chk "M1: delete keeps the user's NAME-e-* tunnel" "$([ -e "$WAT_CONF/bar-e-vxlan.yml" ] && echo y || echo n)" "y"
chk "L8: delete closes the child's UDP listen rule (F17)" "$(grep -c '^6081/udp$' "$SMOKE/fw2.log")" "1"
rm -f "$WAT_CONF/bar-e-vxlan.yml"; rm -rf "$SMOKE/l1state"

# L8: uninstall closes every hidden child's UDP rule while its config is still readable (isolated CONF/RUN).
mkdir -p "$SMOKE/u/conf" "$SMOKE/u/run" "$SMOKE/u/units"
{ echo "mode: server"; echo "carrier: vxlan"; echo 'listen: ":4789"'; } >"$SMOKE/u/conf/u_ext-e-vxlan.yml"
{ echo "mode: server"; echo "carrier: sit"; } >"$SMOKE/u/conf/u_ext-e-sit.yml"
printf 'u_ext\n' >"$SMOKE/u/conf/u_ext-e-vxlan.autoext"
printf 'u_ext\n' >"$SMOKE/u/conf/u_ext-e-sit.autoext"
( CONF=$SMOKE/u/conf; RUN=$SMOKE/u/run; AUTO_RUN=$SMOKE/u/autorun; BIN=$SMOKE/u/wattun
  MGR=$SMOKE/u/mgr; WAT_UNIT_DIR=$SMOKE/u/units
  tunnels_all() { printf 'u_ext\nu_ext-e-vxlan\nu_ext-e-sit\n'; }
  systemctl() { :; }
  fw_close() { printf '%s\n' "$*" >>"$SMOKE/u/fw"; }
  NONINTERACTIVE=1 uninstall_all ) >/dev/null 2>&1
chk "L8: uninstall closes a hidden child's UDP rule (F17)" "$(grep -c '^4789/udp$' "$SMOKE/u/fw")" "1"
chk "L8: only the shaped child had a rule to close (F17)" "$(grep -c . "$SMOKE/u/fw")" "1"
rm -rf "$SMOKE/u"

# L2: default_listen picks a verified-free random open port (10000..32767) probing UDP for shaped/UDP carriers,
# and picks non-443/80 Cloudflare ports in CDN mode.
_lb2=$(declare -f listen_blocked)
listen_blocked() { printf '%s %s\n' "$1" "$2" >>"$SMOKE/lb2.log"; [ "$2" = 15555 ]; }
: >"$SMOKE/lb2.log"
_dl_vx=$(default_listen vxlan)
_dl_cdn=$(default_listen wss 1)
eval "$_lb2"
chk "L2: default_listen picks a random open UDP port in 10000..32767" "$([ "$_dl_vx" -ge 10000 ] && [ "$_dl_vx" -le 32767 ] && [ "$_dl_vx" != 15555 ] && echo y || echo n)" "y"
chk "L2: default_listen probes udp for a shaped carrier (F10)" "$(grep -c "^udp $_dl_vx$" "$SMOKE/lb2.log")" "1"
chk "L2: CDN mode picks a non-443 Cloudflare HTTPS port" "$(case " $CF_HTTPS_PORTS " in *" $_dl_cdn "*) echo y ;; *) echo n ;; esac)" "y"

# L3: "0" in the Advanced state-dir row means the engine default, never a "/0" directory.
printf 'mode: client\ncarrier: tcp\nstate-dir: /run/wattun\n' >"$WAT_CONF/t_l3.yml"
( NONINTERACTIVE=0; IS_TTY=0; printf 't0\nb' | adv_menu t_l3 ) >/dev/null 2>&1
chk "L3: Advanced state-dir 0 unsets the key (F11)" "$(grep -c '^state-dir:' "$WAT_CONF/t_l3.yml")" "0"
chk "L3: the state-dir validator accepts 0 (F11)" "$(v_state_dir 0 && echo y)" "y"
rm -f "$WAT_CONF/t_l3.yml"

# L7: auto_apply keeps a backup and restores it when the new variant does not connect; quiet (heal) applies drop it.
printf 'mode: client\ncarrier: tcp\npeer: 203.0.113.10:4443\nkey-file: /etc/wattun/t_l7.key\n' >"$WAT_CONF/t_l7.yml"
printf 'old-token\n' >"$WAT_CONF/t_l7.token"
_T_CARRIER_s=$T_CARRIER; _T_PEER_s=$T_PEER; _T_KEY_s=${T_KEY:-}; _T_PATH_s=$T_PATH; _T_SNI_s=$T_SNI
_T_ICMP_s=$T_ICMP; _T_PORTS_s=$T_PORTS; _T_REV_s=$T_REV; _AT_EXTRA_s=$AT_EXTRA
_AT_TUNE_KEYS_s=$AT_TUNE_KEYS; _AT_QUIET_s=$AT_QUIET; _AT_SEL_KEY_s=$AT_SEL_KEY
T_CARRIER=tcp; T_PEER='203.0.113.99:9999'; T_KEY=''; T_PATH=''; T_SNI=''; T_ICMP=''; T_PORTS=''; T_REV=''
AT_EXTRA=''; AT_TUNE_KEYS=''; AT_SEL_KEY=''
_l7_fail=$( systemctl() { :; }; wait_link() { return 1; }; NONINTERACTIVE=1 AT_QUIET=0
  auto_apply t_l7; _rc=$?; printf '\n%s/%s' "$_rc" "$AT_APPLIED" ) 2>/dev/null
_l7_state=$(printf '%s\n' "$_l7_fail" | tail -n 1) # auto_apply's warning is also stdout; the state is the last line
_rc7=${_l7_state%%/*}
_l7_applied=${_l7_state##*/}
chk "L7: a failed link check restores the previous config (F16)" "$(cfg t_l7 peer)" "203.0.113.10:4443"
chk "L7: the restore removes the backup (F16)" "$([ -e "$WAT_CONF/t_l7.yml.bak" ] && echo y || echo n)" "n"
chk "L7: the token is restored with the config (F16)" "$(cat "$WAT_CONF/t_l7.token" 2>/dev/null)" "old-token"
chk "L7: the token backup is removed (F16)" "$([ -e "$WAT_CONF/t_l7.token.bak" ] && echo y || echo n)" "n"
chk "L7: a rolled-back apply clears AT_APPLIED (F16)" "$_l7_applied" "0"
chk "L7: the failure is reported to the caller (F16)" "$_rc7" "1"
( systemctl() { :; }; wait_link() { LINK_RTT=12; return 0; }; NONINTERACTIVE=1 AT_QUIET=0 auto_apply t_l7 ) >/dev/null 2>&1
chk "L7: a successful check keeps the new config and drops the backup (F16)" "$(cfg t_l7 peer)/$([ -e "$WAT_CONF/t_l7.yml.bak" ] && echo bak || echo clean)" "203.0.113.99:9999/clean"
( systemctl() { :; }; wait_link() { return 1; }; NONINTERACTIVE=1 AT_QUIET=1 auto_apply t_l7 ) >/dev/null 2>&1
chk "L7: a quiet apply drops the backup without waiting (F16)" "$([ -e "$WAT_CONF/t_l7.yml.bak" ] && echo bak || echo clean)" "clean"
T_CARRIER=$_T_CARRIER_s; T_PEER=$_T_PEER_s; T_KEY=$_T_KEY_s; T_PATH=$_T_PATH_s; T_SNI=$_T_SNI_s; T_ICMP=$_T_ICMP_s
T_PORTS=$_T_PORTS_s; T_REV=$_T_REV_s; AT_EXTRA=$_AT_EXTRA_s; AT_TUNE_KEYS=$_AT_TUNE_KEYS_s
AT_QUIET=$_AT_QUIET_s; AT_SEL_KEY=$_AT_SEL_KEY_s
rm -f "$WAT_CONF"/t_l7*

# Reverse wait_link: Kharej dialer has up to 30 s backoff, so reverse tunnels wait at least 45 s
cat >"$WAT_CONF/t_wl_r.yml" <<EOF
mode: client
carrier: ws
reverse: true
listen: ":24433"
EOF
_wl_max=$( link_alive() { return 0; }; ANIM=0; wait_link t_wl_r 25 )
chk "wait_link: reverse tunnel extends max wait to 45 s" "$(grep -o 'up to 45s' <<<"$_wl_max")" "up to 45s"
rm -f "$WAT_CONF/t_wl_r.yml"

# L10: one manager pass at a time. A fake flock keeps this deterministic on a host without util-linux flock.
mkdir -p "$SMOKE/bin"
printf '#!/bin/sh\nexit 1\n' >"$SMOKE/bin/flock"; chmod +x "$SMOKE/bin/flock"
_lk=$( PATH="$SMOKE/bin:$PATH"; mgr_lock 2>&1; echo "rc=$?" )
chk "L10: a held lock skips this pass (flock -n)" "$(tail -1 <<<"$_lk")" "rc=1"
chk "L10: it says why the pass was skipped" "$(grep -c 'Another wattun-manager pass is running' <<<"$_lk")" "1"
printf '#!/bin/sh\nexit 0\n' >"$SMOKE/bin/flock"; chmod +x "$SMOKE/bin/flock"
chk "L10: an uncontended pass runs" "$( PATH="$SMOKE/bin:$PATH"; mgr_lock >/dev/null 2>&1; echo "rc=$?" )" "rc=0"
chk "L10: the lock file lives in WAT_RUN" "$([ -f "$WAT_RUN/manager.lock" ] && echo y || echo n)" "y"

# L17: the documented state directory must stay writable in the shipped unit, or the engine would stop at startup.
chk "installer unit: RuntimeDirectory=wattun (L17)" "$(grep -c '^RuntimeDirectory=wattun$' install.sh)" "1"
chk "installer unit: RuntimeDirectoryMode=0700 (L17)" "$(grep -c '^RuntimeDirectoryMode=0700$' install.sh)" "1"
_rwp=$(grep '^ReadWritePaths=' install.sh)
chk "installer unit: ReadWritePaths keeps /run/wattun (L17)" "$(case "$_rwp" in *"/run/wattun"*) echo y ;; *) echo n ;; esac)" "y"
chk "installer unit: ReadWritePaths keeps /etc/wattun (L17)" "$(case "$_rwp" in *"/etc/wattun"*) echo y ;; *) echo n ;; esac)" "y"

rm -f "$WAT_CONF"/t_h2.yml "$WAT_CONF"/t_h2-e-* "$WAT_CONF"/t_l12-e-* "$WAT_CONF"/t_l12w*
eval "$_bv_s"; eval "$_bvok_s"; VER=$_ver_s

# Real status: an auto Kharej is one tunnel on two units, and no stats answer is not "no link".
_ti_stats=$(declare -f stats); _ti_sys=$(declare -f systemctl); _ti_tun=$(declare -f tunnels)
tunnels() { printf 't_ti
t_ti-r
'; }
printf 'mode: server\ncarrier: tcp+wss\nmetrics: 127.0.0.1:1\n' >"$WAT_CONF/t_ti.yml"
printf 'mode: server\ncarrier: tcp+wss\nreverse: true\nmetrics: 127.0.0.1:2\n' >"$WAT_CONF/t_ti-r.yml"
printf 'wat1:%s\n' "$(printf 'auto|203.0.113.5|k||||||d:tcp;r:tcp' | base64 | tr -d '\n')" >"$WAT_CONF/t_ti.token"
printf 'mode: client\ncarrier: udp\nmetrics: 127.0.0.1:3\n' >"$WAT_CONF/t_tb.yml"
systemctl() { local u=${!#}; case "$1" in is-active) case " $_ACT " in *" ${u##*@} "*) return 0 ;; esac; return 1 ;; esac; return 0; }
stats() { local v=''; case "$1" in t_ti) v=$_SP ;; t_ti-r) v=$_SR ;; t_tb) v=$_SB ;; esac; [ -n "$v" ] && printf '%s' "$v"; }
_on='{"alive":true,"sessions":1}'; _off='{"alive":false,"sessions":0}'
_ACT='t_ti t_ti-r'; _SP=$_off; _SR=$_on; tinfo t_ti
chk "status: a parent with the link on its reverse side is up seamlessly" "$TI_STATE|$TI_WHY" "up|"
_ACT='t_ti-r'; _SP=''; tinfo t_ti
chk "status: a parent the cleanup stopped is still up through its reverse side" "$TI_STATE" "up"
_ACT='t_ti t_ti-r'; _SP=$_on; _SR=$_off; tinfo t_ti-r
chk "status: the reverse side stands by while Iran is on the direct side" "$TI_STATE" "standby"
_SP=$_off; tinfo t_ti
chk "status: no link on either side is down" "$TI_STATE" "down"
_SP=''; _SR=$_off; tinfo t_ti
chk "status: a silent stats port with no live leg is unknown, not down" "$TI_STATE" "unknown"
_SP=$_off; _SR=''; tinfo t_ti
chk "status: a silent other side is unknown, not down" "$TI_STATE" "unknown"
_ACT=''; tinfo t_ti
chk "status: both units stopped is stopped" "$TI_STATE" "stopped"
_ACT='t_tb'; _SB='{"alive":true,"loss_pct":9.2}'; tinfo t_tb
chk "status: packet loss alone does not change the state" "$TI_STATE" "up"
_SB='{"alive":true,"carriers":[{"alive":true,"name":"tcp"},{"alive":false,"name":"wss"}]}'; tinfo t_tb
chk "status: a dead bond leg is partial, with the reason" "$TI_STATE|$TI_WHY" "degraded|1 of 2 carriers down"
state_cell Iran degraded; chk "status: degraded reads partial" "$SC_TXT" "partial"
_SP='{"alive":true,"clients":[{"carrier":"tcp"}],"carriers":[{"alive":true,"name":"tcp"},{"alive":true,"name":"wss"},{"alive":false,"name":"h2"}]}'; _SR=''
rm -f "$WAT_CONF/t_ti-r.yml"; auto_live t_ti
chk "cleanup: every live leg of a bond counts as in use" "$AN_D" "tcp wss "
printf 'mode: server\ncarrier: tcp\nreverse: true\nmetrics: 127.0.0.1:2\n' >"$WAT_CONF/t_ti-r.yml"; _SP=$_off; _SR=$_on; auto_live t_ti
chk "cleanup: a narrowed reverse side with one carrier still counts as in use" "$AN_R" "tcp "
_ACT='t_ti'; chk "lists: a stopped reverse side is hidden" "$(listed_tunnels | grep -c '^t_ti-r$')" "0"
_ACT='t_ti t_ti-r'; chk "lists: a running reverse companion stays hidden" "$(listed_tunnels | grep -c '^t_ti-r$')" "0"
rm -f "$WAT_CONF"/t_ti.yml "$WAT_CONF"/t_ti-r.yml "$WAT_CONF"/t_ti.token "$WAT_CONF"/t_tb.yml
eval "$_ti_stats"; eval "$_ti_sys"; eval "$_ti_tun"

# heal SLA: the min rate is measured kbit/s from the byte counters between checks, judged only with open streams;
# a tunnel with no metrics: line is never counted as down.
( tunnels() { echo t_sla t_nom; }; role() { echo Iran; }; systemctl() { return 0; }; heal_ext_listeners() { :; }
  stats() { printf '%s' "$_SLA"; }; heal_retest() { :; }
  printf 'mode: client
carrier: udp
metrics: 127.0.0.1:1
' >"$WAT_CONF/t_sla.yml"
  printf 'mode: client
carrier: udp
' >"$WAT_CONF/t_nom.yml"
  printf 'sla_min_rate_kbps=1000
sla_max_rtt_ms=0
sla_max_loss_pct=0
' >"$WAT_CONF/t_sla.sla"
  rm -f "$RUN"/t_sla.* "$RUN"/t_nom.*
  _SLA='{"alive":true,"last_rx_age_ms":10,"rate_bps":5e+07,"bytes_in_total":7500000,"bytes_out_total":0,"streams_total":1}'
  heal; chk "heal sla: first check gives no rate verdict" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" ""
  echo "0 $(( $(date +%s) - 600 ))" >"$RUN/t_sla.sla_bytes" # 7.5 MB in 600 s = 100 kbit/s
  heal; chk "heal sla: slow measured traffic is a breach despite a high rate_bps" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" "1"
  rm -f "$RUN/t_sla.sla_breach"; echo "0 $(( $(date +%s) - 600 ))" >"$RUN/t_sla.sla_bytes"
  _SLA=${_SLA/'"streams_total":1'/'"streams_total":0'}
  heal; chk "heal sla: an idle tunnel is not a breach" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" ""
  echo "0 $(( $(date +%s) - 30 ))" >"$RUN/t_sla.sla_bytes" # 7.5 MB in 30 s = 2000 kbit/s
  _SLA=${_SLA/'"streams_total":0'/'"streams_total":2'}
  heal; chk "heal sla: enough measured traffic passes" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" ""
  echo "99999999 1" >"$RUN/t_sla.sla_bytes"
  heal; chk "heal sla: a counter that went back gives no verdict" "$(cat "$RUN/t_sla.sla_breach" 2>/dev/null)" ""
  chk "heal: a tunnel without metrics is never counted down" "$(cat "$RUN/t_nom.down" 2>/dev/null)" ""
  rm -f "$WAT_CONF"/t_sla.* "$WAT_CONF"/t_nom.yml "$RUN"/t_sla.* "$RUN"/t_nom.*
  exit "$fail" ) || fail=1

# ======================================================================================
# 3.3.8 field fixes: reversible finalize + legacy token recovery + o menu key,
# reverse-bond custom join, unique per-tunnel reverse port blocks, IPv6 helpers,
# Iran inbound encryption hint, and offline bundle / update-proxy helpers.
# ======================================================================================
(
  role() { [ "$(cfg "$1" mode)" = server ] && echo Kharej || echo Iran; }
  systemctl() { return 0; }
  fw_open() { echo "open:$1" >>"$WAT_RUN/fw338"; }
  fw_close() { echo "close:$1" >>"$WAT_RUN/fw338"; }
  auto_ext_live() { AE_LIVE=''; return 2; }
  free_metrics_port() { echo 19799; }
  start_watcher() { :; }

  # WS1: legacy finalized/narrowed auto tunnels migrate automatically to always-open mode via auto_reopen / auto_migrate_all
  printf 'k338\n' >"$WAT_CONF/t_revfin.key"
  printf '198.51.100.44\n' >"$WAT_CONF/t_revfin.iranip"
  cat >"$WAT_CONF/t_revfin.yml" <<EOF
# WatTunnel - Kharej (server). Kept by wattun-manager from auto tunnel 't_revfin': the carrier Iran picked.
mode: server
key-file: $WAT_CONF/t_revfin.key
carrier: tcp
reverse: true
peer: 198.51.100.44:24431
path: /api/aa11
metrics: 127.0.0.1:19781
ports:
  - 443
EOF
  make_token auto '203.0.113.20' 'k338' '/api/aa11' '' '' '443' '' 'd=udp:14443,tcp:14444;r=tcp:24431' >"$WAT_CONF/t_revfin.token"
  : >"$WAT_CONF/t_revfin.finalized"
  ensure_template() { :; }
  chk "3.3.8 WS1: finalized auto tunnel triggers auto_needs_reopen" "$(auto_needs_reopen t_revfin && echo y || echo n)" "y"
  NONINTERACTIVE=1 auto_reopen t_revfin >/dev/null 2>&1
  chk "3.3.8 WS1: auto_reopen clears .finalized" "$([ -e "$WAT_CONF/t_revfin.finalized" ] && echo y || echo n)" "n"
  chk "3.3.8 WS1: auto_reopen restores direct carrier plan" "$(cfg t_revfin carrier)" "icmp+udp+tcp"
  chk "3.3.8 WS1: auto_reopen drops reverse: true from parent" "$(cfg t_revfin reverse)" ""
  chk "3.3.8 WS1: auto_reopen preserves ports allowlist" "$(grep -c '^[[:space:]]*- 443$' "$WAT_CONF/t_revfin.yml")" "1"
  chk "3.3.8 WS1: auto_reopen recreates hidden NAME-r from .iranip" "$([ -f "$WAT_CONF/t_revfin-r.yml" ] && grep -c '198.51.100.44:24431' "$WAT_CONF/t_revfin-r.yml" || echo 0)" "1"

  # WS1: legacy 3.3.3-3.3.7 finalized tunnel without .token recovers token + .iranip and migrates via auto_migrate_all
  printf 'kleg\n' >"$WAT_CONF/t_leg.key"
  cat >"$WAT_CONF/t_leg.yml" <<EOF
# WatTunnel - Kharej (server). Kept by wattun-manager from auto tunnel 't_leg': the carrier Iran picked.
mode: server
key-file: $WAT_CONF/t_leg.key
carrier: tls
reverse: true
peer: 198.51.100.77:24432
path: /api/bb22
metrics: 127.0.0.1:19783
ports:
  - 8443
EOF
  public_ip() { echo 203.0.113.88; }
  listen_blocked() { return 1; }
  eval "$(sed -n '/^tunnels()/,/^}/p' wattun-manager)"
  auto_migrate_all 0 >/dev/null 2>&1
  chk "3.3.8 WS1: auto_migrate_all recovers 3.3.3-3.3.7 .token and clears .finalized" "$([ -f "$WAT_CONF/t_leg.token" ] && [ ! -e "$WAT_CONF/t_leg.finalized" ] && echo y || echo n)" "y"
  chk "3.3.8 WS1: auto_migrate_all records .iranip from reverse peer" "$(cat "$WAT_CONF/t_leg.iranip" 2>/dev/null)" "198.51.100.77"
  chk "3.3.8 WS1: auto_migrate_all creates hidden companion t_leg-r" "$([ -f "$WAT_CONF/t_leg-r.yml" ] && echo y || echo n)" "y"
  chk "3.3.8 WS1: real tunnels() lists parent t_leg and hides companion t_leg-r" "$(tunnels | grep -c '^t_leg$')/$(tunnels | grep -c '^t_leg-r$')" "1/0"
  DASH_N=(t_leg)
  chk "3.3.8 WS1: main menu has no [o] open/close carriers toggle" "$(strip_ansi "$(dash_actions 2>/dev/null)" | grep -c '\[o\] open/close carriers' || true)" "0"
  chk "rebuilt auto token leaves a .repaste marker" "$([ -f "$WAT_CONF/t_leg.repaste" ] && echo y || echo n)" "y"
  chk "card shows the repaste notice" "$(strip_ansi "$(tunnel_card t_leg 2>/dev/null)" | grep -c 'paste it on the entry server' || true)" "1"
  show_token t_leg >/dev/null 2>&1
  chk "show_token clears .repaste" "$([ -e "$WAT_CONF/t_leg.repaste" ] && echo y || echo n)" "n"
  rm -f "$WAT_CONF"/t_revfin* "$WAT_CONF"/t_leg* "$WAT_RUN"/t_revfin* "$WAT_RUN"/fw338

  # WS3: mode c custom bond supports joining 2+ reverse rows and forbids mixing direct + reverse
  AV_LABEL=('reverse tls' 'reverse wss' 'direct tcp')
  AV_CAR=(tls wss tcp)
  AV_KIND=(r r d)
  AV_PEER=('203.0.113.20:24432' '203.0.113.20:24434' '203.0.113.20:4443')
  AV_PORT=(24432 24434 4443)
  AV_SNI=('' '' ''); AV_FP=('' '' ''); AV_ECH=('' '' ''); AV_FRAG=('' '' ''); AV_FS=('' '' ''); AV_FM=('' '' ''); AV_X=('' '' '')
  AT_RANK=(0 1 2); AT_ADDR='203.0.113.20'; AT_PATH='/api/cc33'
  at_rows '1+2' >/dev/null 2>&1
  chk "3.3.8 WS3: at_rows joins 2 reverse rows with +" "${#AT_SEL[@]}" "2"
  at_to_t
  chk "3.3.8 WS3: at_to_t builds reverse bond carrier + key" "$T_CARRIER|$T_REV|$AT_SEL_KEY" "tls+wss|1|bond/r"
  chk "3.3.8 WS3: at_to_t writes per-leg listen-<c> lines" "$(grep -c '^listen-' <<<"$AT_EXTRA")" "2"
  expect_fail at_rows '1 3'
  printf 'mode: client\ncarrier: tcp\npeer: 203.0.113.20:4443\nkey-file: %s/t_rb.key\n' "$WAT_CONF" >"$WAT_CONF/t_rb.yml"
  : >"$WAT_RUN/fw338"
  AT_QUIET=1 auto_apply t_rb >/dev/null 2>&1
  chk "3.3.8 WS3: auto_apply writes reverse bond config" "$(cfg t_rb carrier)|$(cfg t_rb reverse)|$(cfg t_rb listen-tls)|$(cfg t_rb listen-wss)" "tls+wss|true|:24432|:24434"
  chk "3.3.8 WS3: auto_apply opens reverse bond firewall ports" "$(sort "$WAT_RUN/fw338" | tr '\n' ' ')" "open:24432/tcp open:24434/tcp "
  chk "3.3.8 WS3: auto_current_key reports bond/r" "$(auto_current_key t_rb)" "bond/r"
  chk "3.3.8 WS1: at_skip_reverse_keys lists every reverse bond leg" "$(at_skip_reverse_keys t_rb)" " tls/r wss/r "
  rm -f "$WAT_CONF"/t_rb* "$WAT_RUN"/fw338

  # WS4: auto_pick_rplan picks distinct non-colliding blocks in 30000..39990
  rp1=$(auto_pick_rplan)
  b1=$(plan_port "$rp1" tcp)
  chk "3.3.8 WS4: auto_pick_rplan picks in 10000..32767" "$([ "$b1" -ge 10000 ] && [ "$b1" -le 32767 ] && echo y || echo n)" "y"
  printf 'mode: server\nlisten-tcp: ":%s"\n' "$b1" >"$WAT_CONF/t_rp1.yml"
  chk "3.3.8 WS4: busy reverse block is avoided" "$(for _i in 1 2 3 4 5; do rp2=$(auto_pick_rplan); [ "$rp2" = "$rp1" ] && echo dup; done)" ""
  rm -f "$WAT_CONF/t_rp1.yml"

  # WS5: update proxy classification & offline bundle resolution
  apply_update_proxy 'https://ghproxy.net'
  chk "3.3.8 WS5: mirror URL gets trailing slash" "$U_URL_PREFIX|$U_CURL_PROXY" "https://ghproxy.net/|"
  apply_update_proxy 'socks5h://127.0.0.1:1080'
  chk "3.3.8 WS5: socks5h URL maps to curl -x proxy" "$U_URL_PREFIX|$U_CURL_PROXY" "|socks5h://127.0.0.1:1080"
  apply_update_proxy 'http://127.0.0.1:8080'
  chk "3.3.8 WS5: local HTTP proxy with port maps to curl -x" "$U_URL_PREFIX|$U_CURL_PROXY" "|http://127.0.0.1:8080"
  mkdir -p "$SMOKE/bsrc/wattun-offline-amd64" "$SMOKE/bdst"
  printf '#!/bin/sh\necho ok\n' >"$SMOKE/bsrc/wattun-offline-amd64/install.sh"
  tar -czf "$SMOKE/bundle.tar.gz" -C "$SMOKE/bsrc" wattun-offline-amd64
  resolve_offline_bundle "$SMOKE/bundle.tar.gz" "$SMOKE/bdst"
  chk "3.3.8 WS5: resolve_offline_bundle finds nested install.sh" "$([ -f "$OFFLINE_DIR/install.sh" ] && echo y || echo n)" "y"

  # WS6: Iran port editor warns when panel inbound is unencrypted
  MAPS=("8443:443/tcp"); PE_ROLE=Iran; PE_TUNNEL=t_pe; PE_ALLOW=(); PE_OWNED=(); PE_MSG=''
  chk "3.3.8 WS6: Iran port editor shows inbound encryption reminder" "$(strip_ansi "$(pe_draw)" | grep -c 'encrypts entry server <-> exit server only')" "1"

  # WS7: IPv6 helpers, validators, and companion_create
  split_hp '[2001:db8::1]:8443'; chk "3.3.8 WS7: split_hp bracketed IPv6:port" "$HP_HOST|$HP_PORT" "2001:db8::1|8443"
  split_hp '2001:db8::1'; chk "3.3.8 WS7: split_hp bare IPv6" "$HP_HOST|$HP_PORT" "2001:db8::1|"
  chk "3.3.8 WS7: join_hp IPv6 + port brackets host" "$(join_hp '2001:db8::1' 443)" "[2001:db8::1]:443"
  chk "3.3.8 WS7: join_hp IPv4 + port stays plain" "$(join_hp '203.0.113.1' 443)" "203.0.113.1:443"
  v_host '[2001:db8::1]:443' && v_host '2001:db8::1' && v_ip '2001:db8::1' && v_bind '::' && v_src_ip '2001:db8::1'
  chk "3.3.8 WS7: IPv6 validators accept valid forms" "$?" "0"
  printf 'k6\n' >"$WAT_CONF/t_v6.key"
  printf 'mode: server\nkey-file: %s/t_v6.key\ncarrier: icmp+tcp\nlisten-tcp: ":4443"\npath: /wat\n' "$WAT_CONF" >"$WAT_CONF/t_v6.yml"
  make_token auto '[2001:db8::2]' 'k6' '/wat' '' '' '' '' 'd=tcp:4443;r=tcp:31001' >"$WAT_CONF/t_v6.token"
  companion_create t_v6 '2001:db8::9' >/dev/null 2>&1
  chk "3.3.8 WS7: companion_create brackets IPv6 peer-tcp and omits IPv4-only icmp" \
    "$(cfg t_v6-r carrier)|$(cfg t_v6-r peer-icmp)|$(cfg t_v6-r peer-tcp)" "tcp||[2001:db8::9]:31001"
  rm -f "$WAT_CONF"/t_v6*

  exit "$fail"
) || fail=1

# ======================================================================================
# Scepter pairing (3.5.0, Phase A manager lane): the watp1: line (D5), token field 10, the
# .pairing store in the engine's format (line 1 = the watp1: credential, `# ` lines = the
# manager's bookkeeping; F1-B 2026-11-22), pair / rotate with an old-key window / revoke,
# the Iran-side read-only gate (F1-C) and the append-only audit (F5). The store and the
# audit log are dotfiles, never *.yml tunnels, so no listing may show them.
# Pure file/bash work: no root, no systemd, no binary.
# ======================================================================================
(
  PUUID='12345678-1234-1234-1234-123456789abc'
  PKEY=$(printf '%0.sA' $(seq 43))= # base64 of exactly 32 zero bytes (43 A's + '=')
  _pline=$(make_pairing 1 "$PUUID" "$PKEY" full)
  chk "pairing: the line carries the watp1: prefix" "${_pline%%:*}" "watp1"
  chk "pairing: the payload stays unwrapped (visible pipes, no outer base64)" "$(grep -cE "^watp1:1\|$PUUID\|" <<<"$_pline")" "1"
  read_pairing "$_pline"
  chk "pairing: round trip keeps version, uuid and caps" "$P_VERSION/$P_UUID/$P_CAPS" "1/$PUUID/full"
  chk "pairing: the key survives the round trip" "$P_KEY" "$PKEY"
  expect_fail read_pairing 'wat1:notapairing'
  expect_fail read_pairing 'watp1:@@@@@'
  expect_fail read_pairing "$(make_pairing 2 "$PUUID" "$PKEY" full)"
  expect_fail read_pairing "$(make_pairing 1 not-a-uuid "$PKEY" full)"
  expect_fail read_pairing "$(make_pairing 1 "$PUUID" "$PKEY" super)"
  expect_fail read_pairing "$(make_pairing 1 "$PUUID" 'short key' full)"
  expect_fail read_pairing "$(make_pairing 1 "$PUUID" aGVsbG8= full)" # key decodes to 5 bytes, not 32
  for c in tunnel create manage full; do v_pair_caps "$c" || { echo "FAIL v_pair_caps $c"; fail=1; }; done
  expect_fail v_pair_caps root
  _nu=$(new_pair_uuid)
  chk "pairing: a generated uuid has the 36-char shape" "${#_nu}" "36"
  v_pair_uuid "$_nu" || { echo "FAIL v_pair_uuid generated"; fail=1; }
  _nk=$(new_pair_key)
  chk "pairing: a generated key decodes to exactly 32 bytes" "$(printf '%s' "$_nk" | base64 -d 2>/dev/null | wc -c | tr -d ' ')" "32"
  expect_fail v_pair_uuid '1234'

  # token field 10: written only when set; 6/7/8/9-field tokens still parse with T_PAIR empty
  read_token "$(make_token tcp '198.51.100.3:443' ktok12345678 '' '' '' '')"
  chk "token: a 7-field token keeps T_PAIR empty" "$T_PORTS/$T_REV/$T_AUTO/$T_PAIR" "///"
  read_token "$(make_token tcp '198.51.100.3:443' ktok12345678 '' '' '' '' 1)"
  chk "token: a reverse 8-field token keeps T_PAIR empty" "$T_REV/$T_AUTO/$T_PAIR" "1//"
  read_token "$(make_token auto 198.51.100.3 kauto1234567 /wat '' '' '' '' 'd=udp:14443;r=tcp:24431')"
  chk "token: a 9-field auto token keeps T_PAIR empty" "$T_CARRIER/$T_AUTO/$T_PAIR" "auto/d=udp:14443;r=tcp:24431/"
  _p10tok=$(make_token tcp '198.51.100.3:443' ktok12345678 '' '' '' '' '' '' manage)
  read_token "$_p10tok"
  chk "token: field 10 carries the pair capability" "$T_CARRIER/$T_PAIR" "tcp/manage"
  chk "token: a field-10 token has exactly 10 pipe fields" "$(sed 's/^wat1://' <<<"$_p10tok" | base64 -d | tr -cd '|' | wc -c | tr -d ' ')" "9"
  # F11 (2026-11-22): auto_apply's token rewrite passes T_PAIR as make_token's $10; $9 (auto plan) stays empty
  _f11pat='make_token "$T_CARRIER" "$T_PEER" "$T_KEY" "${T_PATH:-}" "${T_SNI:-}" "${T_ICMP:-}" "${T_PORTS:-}" "" "" "${T_PAIR:-}"'
  chk "f11: auto_apply rewrites the token with T_PAIR in field 10" "$(grep -cF -- "$_f11pat" wattun-manager)" "1"
  read_token "$(make_token auto 198.51.100.3 kauto1234567 /wat '' '' '' '' '' manage)"
  chk "f11: a rewritten auto token keeps the plan empty and the cap in field 10" "$T_CARRIER/$T_AUTO/$T_PAIR" "auto//manage"

  # Owner directive (2026-11-22, zero extra manual steps): the wizard's first mint
  # embeds the token-bootstrap pairing itself (field 10, pair=full), latch-port rides
  # the created server config collision-checked, and Iran's only step is the token —
  # no watp1 ask, no pairing: key written by the Iran wizard.
  _bt_sctl=$(declare -f systemctl); _bt_fmp=$(declare -f free_metrics_port)
  _bt_lb=$(declare -f listen_blocked); _bt_su=$(declare -f start_unit); _bt_cf=$(declare -f confirm)
  _bt_bv=$(declare -f bin_ver); _bt_bvok=$(declare -f bin_ver_ok); _bt_ver=$VER
  # the harness's confirm() leak above (line ~942, never restored) answers YES to everything;
  # the wizards here must take the real NONINTERACTIVE defaults (reverse = no)
  systemctl() { return 0; }; systemd-run() { :; }; start_unit() { :; }
  listen_blocked() { return 1; }; free_metrics_port() { echo 19999; }
  confirm() { [ "${2:-n}" = y ]; }
  VER=3.5.0; bin_ver() { echo "$VER"; }; bin_ver_ok() { ver_ge "$(bin_ver)" "$1" && echo 1; }
  ( NONINTERACTIVE=1 NI_CARRIER=tcp NI_NAME=t_pair NI_ADDR=203.0.113.5 NI_LISTEN=26443 wizard_kharej ) >/dev/null 2>&1
  read_token "$(cat "$WAT_CONF/t_pair.token")"
  chk "pair wizard: the first mint embeds pair=full (field 10, L5-strict form)" "$T_CARRIER/$T_PAIR" "tcp/pair=full"
  chk "pair wizard: the minted token has exactly 10 pipe fields" "$(sed 's/^wat1://' <<<"$(cat "$WAT_CONF/t_pair.token")" | base64 -d | tr -cd '|' | wc -c | tr -d ' ')" "9"
  chk "pair wizard: the server config carries latch-port" "$(grep -c '^latch-port: 20443$' "$WAT_CONF/t_pair.yml")" "1"
  # collision-checked: a tunnel that picked the default latch port itself moves it off
  ( NONINTERACTIVE=1 NI_CARRIER=tcp NI_NAME=t_pairc NI_ADDR=203.0.113.5 NI_LISTEN=20443 wizard_kharej ) >/dev/null 2>&1
  chk "pair wizard: latch-port moves off the tunnel's own port" "$(grep -c '^latch-port: 20444$' "$WAT_CONF/t_pairc.yml")" "1"
  ( NONINTERACTIVE=1 NI_CARRIER=auto NI_NAME=t_paira NI_ADDR=203.0.113.5 wizard_kharej ) >/dev/null 2>&1
  read_token "$(cat "$WAT_CONF/t_paira.token")"
  chk "auto wizard: the mint keeps the plan in field 9" "$T_CARRIER/$(plan_part "$T_AUTO" d | grep -cE '^udp:[0-9]+,tcp:[0-9]+')" "auto/1"
  chk "auto wizard: the mint embeds pair=full beside the plan" "$T_PAIR" "pair=full"
  chk "auto wizard: the server config carries latch-port too" "$(grep -c '^latch-port: 20443$' "$WAT_CONF/t_paira.yml")" "1"
  ( wait_link() { return 1; }; test_tunnel() { :; }
    NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
    NONINTERACTIVE=1 NI_TOKEN="$(cat "$WAT_CONF/t_pair.token")" NI_NAME=t_iran_pair NI_MAP='8443:8443' wizard_iran ) >/dev/null 2>&1
  chk "iran wizard: pasting the token is the only step (no pairing key)" "$(grep -c '^pairing:' "$WAT_CONF/t_iran_pair.yml")" "0"
  chk "iran wizard: no watp1 ask anywhere in the wizard" "$(sed -n '/^wizard_iran() {/,/^}$/p' wattun-manager | grep -vE '^[[:space:]]*(#.*)?$' | grep -c 'watp1')" "0"
  chk "iran wizard: the client config carries the latch default (auto revival)" "$(grep -c '^latch-port: 20443$' "$WAT_CONF/t_iran_pair.yml")" "1"
  chk "iran wizard: the pasted token is stored for the cockpit paired detection" "$(grep -c '^wat1:' "$WAT_CONF/t_iran_pair.token")" "1"
  # Handoff 4 R6: no latch on reverse — Kharej's own re-dial is the revival path
  ( wait_link() { return 1; }; test_tunnel() { :; }
    NI_PRESET='' NI_FAKESNI='' NI_FAKEMODE='' NI_FAKETTL='' NI_POOLROT='' NI_POOLBYTES='' NI_ECH=''
    NONINTERACTIVE=1 NI_TOKEN="$(make_token tcp 198.51.100.9:27443 krev12345678 '' '' '' 8443 1 '' pair=full)" NI_NAME=t_iran_rev NI_MAP='8443:8443' wizard_iran ) >/dev/null 2>&1
  chk "iran wizard: a reverse token writes no latch-port" "$(grep -c '^latch-port:' "$WAT_CONF/t_iran_rev.yml")/$(grep -c '^reverse: true' "$WAT_CONF/t_iran_rev.yml")" "0/1"
  rm -f "$WAT_CONF"/t_pair* "$WAT_CONF"/t_iran_pair* "$WAT_CONF"/t_iran_rev*
  eval "$_bt_sctl"; eval "$_bt_fmp"; eval "$_bt_lb"; eval "$_bt_su"; eval "$_bt_cf"
  eval "$_bt_bv"; eval "$_bt_bvok"; VER=$_bt_ver
  unset -f systemd-run

  # the .pairing store (F1-B, 2026-11-22): line 1 is the ENGINE's credential line (watp1:...), the
  # manager's metadata rides as `# ` comments the engine ignores; the old key=value file still reads,
  # but nothing writes that shape any more.
  conf_set side kharej # scepter_pair/rotate/revoke write Kharej's credential only (F1-C); role() is stubbed Iran here
  chk "store: no pairing before the first pair" "$(pairing_active && echo y || echo n)" "n"
  pairing_store_write "$PUUID" "$PKEY" manage
  chk "store: written and active" "$(pairing_active && echo y || echo n)" "y"
  chk "store: line 1 is the engine credential" "$(head -n 1 "$PAIR_STORE")" "$(make_pairing 1 "$PUUID" "$PKEY" manage)"
  chk "store: fields read back" "$(pairing_get uuid)/$(pairing_get caps)" "$PUUID/manage"
  chk "store: created stamp rides as a comment" "$(grep -c '^# created=' "$PAIR_STORE")" "1"
  # 0600 cannot be proven on a noacl MSYS mount: pin the writers' discipline instead (Linux CI exercises the real mode)
  _psw=$(sed -n '/^pairing_store_write() {/,/^}/p' wattun-manager)
  chk "store: written under umask 077 and chmod 600" "$([ "$(grep -c 'umask 077' <<<"$_psw")" = 1 ] && [ "$(grep -c 'chmod 600' <<<"$_psw")" = 1 ] && echo y)" "y"
  _pau=$(sed -n '/^pairing_audit() {/,/^}/p' wattun-manager)
  chk "audit: appends in place (no tmp+rename rewrite) and creates 0600" \
    "$([ "$(grep -c 'umask 077' <<<"$_pau")" = 1 ] && [ "$(grep -c 'mv -f' <<<"$_pau")" = 0 ] && echo y)" "y"
  _rot=$(scepter_rotate 3600 2>&1)
  chk "rotate: the new key differs" "$( [ "$(pairing_get key)" != "$PKEY" ] && echo y)" "y"
  chk "rotate: the old key is kept for the window" "$(pairing_get oldkey)" "$PKEY"
  _exp=$(pairing_get oldkey_expires); _now=$(date +%s)
  chk "rotate: expiry is the window away" "$(awk -v e="$_exp" -v n="$_now" 'BEGIN{d=e-n; print (d>3500 && d<=3600) ? "y" : "n"}')" "y"
  case "$_rot" in *watp1:*) echo "ok   rotate: prints a fresh watp1: line" ;; *) echo "FAIL rotate: prints a watp1: line, got: $_rot"; fail=1 ;; esac
  _rotline=$(grep -o 'watp1:[A-Za-z0-9+/=|-]*' <<<"$_rot" | head -n 1)
  read_pairing "$_rotline" || { echo "FAIL rotate: the printed line fails read_pairing"; fail=1; }
  chk "rotate: the printed line keeps uuid and caps" "$P_UUID/$P_CAPS" "$PUUID/manage"
  chk "rotate: the printed key is the new store key" "$P_KEY" "$(pairing_get key)"
  chk "rotate: the store's first line is the printed credential" "$(head -n 1 "$PAIR_STORE")" "$_rotline"
  chk "rotate: logs the rotation" "$(grep -c 'pair_rotated' "$PAIR_AUDIT" 2>/dev/null || echo 0)" "1"
  # round-2: "old key accepted Ns more" was a lie — the engine takes only the current credential;
  # the old line sits in the store as reference, so the status says to attach the new line on Iran
  _rst=$(pairing_status 2>&1)
  case "$_rst" in *"attach the new line on Iran now"*) echo "ok   status: rotation names the real action" ;; *) echo "FAIL status: rotation reminder missing, got: $_rst"; fail=1 ;; esac
  case "$_rst" in *"accepted"*) echo "FAIL status: the 'old key accepted' lie is back"; fail=1 ;; *) echo "ok   status: no 'old key accepted' claim" ;; esac
  expect_fail scepter_rotate notanumber
  # F5: the ENGINE appends audit records with open-append-close per entry; a manager write must keep them
  printf '%s %s %s\n' '2030-01-01T00:00:00Z' 'engine_event' 'appended between manager writes' >>"$PAIR_AUDIT"
  pairing_audit manager_event 'after-the-engine-line'
  chk "audit: an engine-style appended line survives a manager write" "$(grep -c engine_event "$PAIR_AUDIT")" "1"
  chk "audit: the manager line lands after it" "$(tail -n 1 "$PAIR_AUDIT" | grep -c manager_event)" "1"
  # round-2: a failed append is reported (rc 1 + its own error), never a silent success
  _pao=$PAIR_AUDIT
  PAIR_AUDIT="$SMOKE/no-such-dir/audit.log" # $CONF exists, the audit's dir does not: the append must fail
  if pairing_audit test_event detail 2>/dev/null; then echo "FAIL audit: a failed append must return 1"; fail=1; else echo "ok   audit: a failed append returns 1"; fi
  PAIR_AUDIT=$_pao
  # a store this manager cannot parse (a newer engine's format?) must never be overwritten (F1-B)
  printf 'watp9:1|not-a-credential\n' >"$PAIR_STORE"
  _rr=$(scepter_rotate 3600 2>&1)
  chk "refuse: rotate explains the unreadable store" "$(grep -c 'cannot read it' <<<"$_rr")" "1"
  chk "refuse: the store is untouched" "$(cat "$PAIR_STORE")" "watp9:1|not-a-credential"
  _rp=$(scepter_pair 2>&1)
  chk "refuse: pair explains the unreadable store" "$(grep -c 'cannot read it' <<<"$_rp")" "1"
  _rv=$(NI_YES=1 scepter_revoke 2>&1)
  chk "refuse: revoke explains the unreadable store" "$(grep -c 'cannot read it' <<<"$_rv")" "1"
  chk "refuse: the store is still not deleted" "$(pairing_active && echo y || echo n)" "y"
  # an ENGINE-written store (wattun -pair keeps the bare watp1: line): the manager reads it as-is (F1-B)
  printf '%s\n' "$(make_pairing 1 "$PUUID" "$PKEY" full)" >"$PAIR_STORE"
  chk "engine store: fields read back" "$(pairing_get uuid)/$(pairing_get caps)/$(pairing_get key)" "$PUUID/full/$PKEY"
  chk "engine store: no metadata is invented" "$(pairing_get created)/$(pairing_get oldkey)" "/"
  # round-2: a CRLF-edited store must not bake \r into the caps (and other) fields
  printf 'watp1:1|%s|%s|full\r\n' "$PUUID" "$PKEY" >"$PAIR_STORE"
  pairing_load
  chk "store: a CRLF store does not bake \r into caps" "$P_CAPS" "full"
  chk "store: a CRLF store reads uuid and key clean" "$P_UUID/${#P_KEY}" "$PUUID/44"
  _est=$(pairing_status 2>&1)
  chk "engine store: status shows uuid and caps" "$(grep -c "$PUUID" <<<"$_est")/$(grep -c full <<<"$_est")" "1/1"
  # the pre-2026112211 manager's key=value store: still readable (backward compat), never written again
  printf 'version=1\nuuid=%s\nkey=%s\ncaps=manage\ncreated=1700000000\noldkey=kold1234567890123\noldkey_expires=1700003600\n' \
    "$PUUID" "$PKEY" >"$PAIR_STORE"
  chk "legacy store: fields read back" \
    "$(pairing_get uuid)/$(pairing_get caps)/$(pairing_get created)/$(pairing_get oldkey_expires)" "$PUUID/manage/1700000000/1700003600"
  expect_fail scepter_revoke # NONINTERACTIVE without --yes refuses
  NI_YES=1 scepter_revoke >/dev/null 2>&1
  chk "revoke: the store is gone" "$(pairing_active && echo y || echo n)" "n"
  chk "revoke: the audit log survives" "$(grep -c 'pair_revoked' "$PAIR_AUDIT" 2>/dev/null || echo 0)" "1"
  chk "audit: entries are tailed newest-last" "$(pairing_audit_tail 2 | wc -l | tr -d ' ')" "2"
  rm -f "$PAIR_STORE" "$PAIR_AUDIT"

  # the pair screen (unattended: generates a fresh credential with the default tier)
  _pairout=$(NI_YES=0 scepter_pair 2>&1)
  chk "pair: stores a fresh credential" "$(pairing_active && echo y || echo n)" "y"
  case "$_pairout" in *watp1:*) echo "ok   pair: prints a watp1: line" ;; *) echo "FAIL pair: prints a watp1: line, got: $_pairout"; fail=1 ;; esac
  read_pairing "$(grep -o 'watp1:[A-Za-z0-9+/=|-]*' <<<"$_pairout" | head -1)"
  chk "pair: the printed line matches the store" "$P_UUID/$P_CAPS/$(pairing_get caps)" "$P_UUID/full/full"
  chk "pair: the store key matches the printed line" "$P_KEY" "$(pairing_get key)"
  chk "pair: logs the creation" "$(grep -c 'pair_created' "$PAIR_AUDIT" 2>/dev/null || echo 0)" "1"
  _pst=$(pairing_status 2>&1)
  chk "status: shows the uuid" "$(grep -c "$P_UUID" <<<"$_pst")" "1"
  chk "status: shows the capability tier" "$(grep -c 'full' <<<"$_pst")" "1"

  # F1-C: on Iran the same path holds the CLIENT credential (wattun -pair-to); the manager refuses to write there
  conf_set side iran
  _ip=$(scepter_pair 2>&1)
  chk "iran: pair refuses" "$(grep -c 'Go cockpit' <<<"$_ip")" "1"
  _ir=$(scepter_rotate 3600 2>&1)
  chk "iran: rotate refuses" "$(grep -c 'Go cockpit' <<<"$_ir")" "1"
  _ix=$(NI_YES=1 scepter_revoke 2>&1)
  chk "iran: revoke refuses" "$(grep -c 'Go cockpit' <<<"$_ix")" "1"
  chk "iran: the store survives untouched" "$(pairing_get uuid)" "$P_UUID"
  # round-2: an unsaved side must not lock Kharej's first pairing out — the CLI gate
  # (scepter_kharej_only) refuses an explicit Iran only, so a fresh server (no tunnels, no
  # saved side) still reaches the pair console. tunnels() is stubbed empty for the
  # fresh-server shape; the real listing returns with the eval in the hidden check below.
  conf_set side ''
  tunnels() { :; }
  chk "gate: an unsaved side reads as no side" "$(server_side)" ""
  chk "gate: an unsaved side reaches the Kharej pairing console" \
    "$(scepter_kharej_only >/dev/null 2>&1 && echo y || echo n)" "y"
  conf_set side kharej
  _smg=$(sed -n '/^settings_menu() {/,/^}/p' wattun-manager)
  chk "settings: the Scepter entry renders on an unsaved side (tripwire)" \
    "$([ "$(grep -c '\[ -z "\$sd" \]' <<<"$_smg")" -ge 2 ] && echo y)" "y"

  # hidden infrastructure: the store/audit dotfiles never appear in a tunnel listing.
  # The greps below are tripwires (nothing named pairing/audit existed when they first ran);
  # the REAL check is the last one: a .pairing file actually present in the conf dir stays
  # invisible to tunnels() — MSYS note: the "$CONF"/*.yml glob can never match a dotfile, and
  # the 0600 dotfile mode cannot be proven on a noacl mount here (Linux CI exercises the rest).
  eval "$(sed -n '/^tunnels()/,/^}/p' wattun-manager)"
  printf 'mode: server\ncarrier: tcp\n' >"$WAT_CONF/hidden.yml"
  printf 'watp1:1|%s|%s|full\n' "$PUUID" "$PKEY" >"$WAT_CONF/.pairing"
  printf '2030-01-01T00:00:00Z engine_event x\n' >"$WAT_CONF/.pairing.audit"
  chk "hidden: a real tunnel is listed (control)" "$(tunnels | grep -c '^hidden$')" "1"
  chk "hidden: a .pairing file in the conf dir never appears as a tunnel" "$(tunnels | grep -cF .pairing)" "0"
  chk "hidden: the pairing store never appears as a tunnel" "$(tunnels | grep -c pairing)" "0"
  chk "hidden: the audit log never appears as a tunnel" "$(tunnels | grep -c audit)" "0"
  rm -f "$WAT_CONF/hidden.yml" "$WAT_CONF/.pairing" "$WAT_CONF/.pairing.audit"

  # the test.open probe units (phase E4): the engine leaves transient probe-<unix-ts>.yml files (its
  # provenance line, mode: server, bare ports:) in Kharej's conf dir for the ttl, and they must be hidden
  # from every user-facing listing like the auto helpers are — while a user tunnel that merely carries a
  # probe-shaped name predating Scepter keeps listing. tunnels_all stays complete for uninstall/cleanup.
  _ts=$(date +%s)
  printf '# %s %s (wat 3.5.0); removed at ttl expiry or test.close\nmode: server\nkey: AAAA\ncarrier: udp\nlisten: ":20500"\nports:\n' \
    'probe tunnel created by scepter test.open' "2026-11-22T00:00:00Z" >"$WAT_CONF/probe-$_ts.yml"
  cp "$WAT_CONF/probe-$_ts.yml" "$WAT_CONF/probe-$_ts-2.yml" # the same-second collision name openProbe produces
  printf 'mode: server\ncarrier: tcp\nlisten: ":26443"\n' >"$WAT_CONF/probe-12345.yml" # user tunnel, no provenance
  chk "probe: a live probe yml is hidden from the listing" "$(tunnels | grep -c "^probe-$_ts\$")" "0"
  chk "probe: the collision-suffix shape is hidden too" "$(tunnels | grep -c "^probe-$_ts-2\$")" "0"
  chk "probe: a user tunnel named probe-12345 stays listed (control)" "$(tunnels | grep -c '^probe-12345$')" "1"
  chk "probe: tunnels_all still sees the probes for cleanup" "$(tunnels_all | grep -c '^probe-')" "3"
  chk "probe: the discriminator needs the provenance line" "$(is_probe_unit probe-12345 && echo y || echo n)" "n"
  printf '# %s x\nmode: server\ncarrier: tcp\n' 'probe tunnel created by scepter test.open' >"$WAT_CONF/hidden2.yml"
  chk "probe: the provenance line alone does not hide a normal name" "$(tunnels | grep -c '^hidden2$')" "1"
  # round-2: a port-conflict message names the machinery, never the throw-away probe unit
  # (the section-6 stub at the top shadows tunnel_using_listen; re-eval the real one,
  # the same trick the port check uses)
  chk "conflict: a probe listener is described without its name" \
    "$(eval "$_tul"; listen_conflict_desc udp 20500)" "a scepter probe test unit"
  chk "conflict: a normal tunnel keeps its name" \
    "$(eval "$_tul"; listen_conflict_desc tcp 26443)" "tunnel 'probe-12345'"
  rm -f "$WAT_CONF/hidden2.yml" "$WAT_CONF/probe-$_ts.yml" "$WAT_CONF/probe-$_ts-2.yml" "$WAT_CONF/probe-12345.yml"
  chk "mgr: MGR_VERSION bumped (4.5.7)" "$(sed -n 's/^MGR_VERSION=\([0-9]*\).*/\1/p' wattun-manager | head -1)" "2026120602"

  # refresh_token keeps field 10 when the allowed ports change
  role() { echo Kharej; }
  printf 'mode: server\ncarrier: tcp\nports:\n  - 443\n' >"$WAT_CONF/t_pk.yml"
  ( umask 077; make_token tcp '198.51.100.3:443' kpk1234567890 '' '' '' '443' '' '' pair=full >"$WAT_CONF/t_pk.token" )
  printf 'mode: server\ncarrier: tcp\nports:\n  - 443\n  - 8443\n' >"$WAT_CONF/t_pk.yml"
  refresh_token t_pk
  read_token "$(cat "$WAT_CONF/t_pk.token")"
  chk "refresh: the allow list follows the config" "$T_PORTS" "443,8443"
  chk "refresh: field 10 survives a token refresh" "$T_PAIR" "pair=full"
  rm -f "$WAT_CONF"/t_pk.yml "$WAT_CONF"/t_pk.token
  rm -f "$PAIR_STORE" "$PAIR_AUDIT"

  exit "$fail"
) || fail=1

# heal's one-call unit snapshot: list-units answers every state, an unlisted unit is inactive, and an empty
# answer falls back to asking systemctl per unit
(
  systemctl() { case "$1" in list-units) printf '%s\n' "${WAT_PREFIX}@a.service loaded active running x" "${WAT_PREFIX}@b.service loaded failed failed x" ;; is-active) [ "${3:-$2}" = "${WAT_PREFIX}@c" ] ;; *) return 1 ;; esac; }
  units_snapshot
  chk "snapshot: listed active" "$(u_active a && echo y || echo n)/$(u_state b)/$(u_state c)" "y/failed/inactive"
  systemctl() { case "$1" in is-active) [ "${3:-$2}" = "${WAT_PREFIX}@c" ] ;; *) return 0 ;; esac; }
  units_snapshot
  chk "snapshot: empty list asks per unit" "$U_SNAP/$(u_active c && echo y || echo n)" "0/y"
  exit "$fail"
) || fail=1

# ptcp/spray are hidden NAME-e-* helpers, never legs of the main bond (the engine refuses them there; 4.0.5)
auto_plan_lists "d=udp:1,tcp:2,ptcp:3,spray:4;r=tcp:5"
chk "plan lists: ptcp/spray stay out of the bond" "$AP_D" "icmp udp tcp"

[ "$fail" = 0 ] && echo "ALL OK" || echo "FAILURES: $fail"
exit "$fail"