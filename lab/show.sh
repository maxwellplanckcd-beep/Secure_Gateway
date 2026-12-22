#!/usr/bin/env bash
# Shows the IKE and ESP packets of a lab capture in full detail, decrypted with the keys from
# the reference SeGW's log of the same session. Needs no root.
#
# Usage: lab/show.sh NAME              every IKE packet, all fields
#        lab/show.sh NAME FRAME [-x]   one packet, IKE or ESP (-x adds the raw bytes)
#        lab/show.sh NAME list         one line per packet
#        lab/show.sh NAME gui          open it in Wireshark, already decrypted
#
# NAME is a pair of files in testdata/ref: NAME.pcapng (lab/capture.sh) and NAME.charon.log
# (lab/strongswan/sswan.sh segw savelog NAME), for example nat-rsa or direct-rsa.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

die() {
	echo "show.sh: $*" >&2
	exit 1
}

if (($# < 1)); then
	sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
fi
name=$1
what=${2:-all}
pcap="$OUT_DIR/$name.pcapng"
log="$OUT_DIR/$name.charon.log"
[[ -r $pcap ]] || die "cannot read $pcap"
[[ -r $log ]] || die "cannot read $log"

# key LABEL prints the first key logged under LABEL as hex. charon logs a header line
# ("Sk_ei secret => 20 bytes") followed by hex dump lines ("   0: E1 DF AF ...").
key() {
	awk -v label="$1" '
		index($0, "] " label " => ") && !on { on = 1; next }
		on && /\[IKE\] +[0-9]+: / {
			sub(/.*\[IKE\] +[0-9]+: /, "")
			hex = substr($0, 1, 48)
			gsub(/ /, "", hex)
			out = out hex
			next
		}
		on { exit }
		END { print tolower(out) }' "$log"
}

# The SPIs of the IKE SA, from the first IKE_SA_INIT response.
read -r spi_i spi_r < <(tshark -r "$pcap" \
	-Y 'isakmp.exchangetype == 34 && isakmp.rspi != 00:00:00:00:00:00:00:00' \
	-T fields -e isakmp.ispi -e isakmp.rspi 2>/dev/null | head -n 1 | tr -d ':') ||
	die "no IKE_SA_INIT response in $pcap"
sk_ei=$(key "Sk_ei secret")
sk_er=$(key "Sk_er secret")
[[ ${#sk_ei} -eq 40 && ${#sk_er} -eq 40 ]] ||
	die "no AES-GCM-128 keys in $log (is ike = 4 set in lab/strongswan/segw/strongswan.conf?)"

decrypt="uat:ikev2_decryption_table:$spi_i,$spi_r,$sk_ei,$sk_er"
decrypt+=',"AES-GCM-128 with 16 octet ICV [RFC5282]",,,"NONE [RFC4306]"'

# --- ESP ------------------------------------------------------------------------------------
# charon doesn't log the ESP keys, but RFC 7296 section 2.17 derives them from values we have:
#
#	KEYMAT = prf+(SK_d, Ni | Nr)       the prf here is HMAC-SHA256
#	       = T1 | T2 | ...             T1 = prf(SK_d, Ni | Nr | 0x01)
#	                                   T2 = prf(SK_d, T1 | Ni | Nr | 0x02)
#
# The first 20 bytes (16 key + 4 salt, AES-GCM-128) are for initiator -> responder, the next
# 20 for responder -> initiator. This covers the Child SA made by the first IKE_AUTH, not
# later rekeyed ones.

# prf KEY DATA prints HMAC-SHA256; all three values are hex.
prf() {
	xxd -r -p <<<"$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -r | cut -d' ' -f1
}

# nonce FLAG prints the last IKE_SA_INIT nonce of the initiator (FLAG 0) or responder (1).
nonce() {
	tshark -r "$pcap" -Y "isakmp.exchangetype == 34 && isakmp.flag_r == $1 && isakmp.nonce" \
		-T fields -e isakmp.nonce 2>/dev/null | tail -n 1 | tr -d ':'
}

# esp_sa SPI KEY prints one row for Wireshark's table of ESP keys.
esp_sa() {
	printf 'uat:esp_sa:"IPv4","*","*","0x%s","AES-GCM with 16 octet ICV [RFC4106]","0x%s","NULL","","32-bit"' "$1" "$2"
}

options=(-o "$decrypt")
# "CHILD_SA s1{1} established with SPIs X_i Y_o": the SeGW (the responder) receives on X and
# sends on Y.
spis=$(sed -nE 's/.*CHILD_SA .* established with SPIs ([0-9a-f]{8})_i ([0-9a-f]{8})_o .*/\1 \2/p' "$log" | head -n 1)
if [[ -z $spis ]]; then
	echo "show.sh: no Child SA in $log, so there is no ESP to decrypt" >&2
elif ! grep -q 'selected proposal: IKE:.*/PRF_HMAC_SHA2_256/' "$log" ||
	! grep -q 'selected proposal: ESP:AES_GCM_16_128/' "$log"; then
	echo "show.sh: ESP stays encrypted: only AES-GCM-128 with PRF-HMAC-SHA256 is supported" >&2
else
	read -r spi_in spi_out <<<"$spis"
	sk_d=$(key "Sk_d secret")
	nonces=$(nonce 0)$(nonce 1)
	t1=$(prf "$sk_d" "${nonces}01")
	keymat=$t1$(prf "$sk_d" "$t1${nonces}02")
	options+=(
		-o esp.enable_encryption_decode:TRUE
		-o esp.enable_authentication_check:TRUE
		-o "$(esp_sa "$spi_in" "${keymat:0:40}")"
		-o "$(esp_sa "$spi_out" "${keymat:40:40}")"
	)
fi

# page shows long output in less, but only on a terminal.
page() {
	if [[ -t 1 ]]; then less -R || true; else cat; fi
}

case $what in
list) tshark -r "$pcap" "${options[@]}" 2>/dev/null ;;
gui) exec wireshark -r "$pcap" "${options[@]}" ;;
all) tshark -r "$pcap" "${options[@]}" -Y isakmp -O isakmp 2>/dev/null | page ;;
*[!0-9]*) die "unknown view '$what': use a frame number, list or gui" ;;
*) tshark -r "$pcap" "${options[@]}" -Y "frame.number == $what" \
	-O eth,ip,udp,isakmp,esp,icmp "${@:3}" 2>/dev/null | page ;;
esac
