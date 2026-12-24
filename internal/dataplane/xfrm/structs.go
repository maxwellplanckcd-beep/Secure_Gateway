//go:build linux && (amd64 || arm64)

package xfrm

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/unix"
)

// The structs below mirror /usr/include/linux/xfrm.h, with the compiler's padding written
// out. TestStructSizes compares them with a C program (lab/tools/xfrm_sizes.c). Fields in
// network byte order are byte arrays; everything else is in host order.

type address [16]byte

func toAddress(a netip.Addr) (x address) {
	if a.IsValid() {
		b := a.As4()
		copy(x[:], b[:])
	}
	return x
}

func (a address) v4() netip.Addr { return netip.AddrFrom4([4]byte(a[:4])) }

func be16(v uint16) (b [2]byte) { binary.BigEndian.PutUint16(b[:], v); return b }
func be32(v uint32) (b [4]byte) { binary.BigEndian.PutUint32(b[:], v); return b }

type selector struct { // struct xfrm_selector, 56 bytes
	Daddr, Saddr           address
	Dport, DportMask       [2]byte
	Sport, SportMask       [2]byte
	Family                 uint16
	PrefixlenD, PrefixlenS uint8
	Proto                  uint8
	_                      [3]byte
	Ifindex                int32
	User                   uint32
}

type id struct { // struct xfrm_id, 24 bytes
	Daddr address
	SPI   [4]byte
	Proto uint8
	_     [3]byte
}

type lifetimeCfg struct { // struct xfrm_lifetime_cfg, 64 bytes
	SoftBytes, HardBytes, SoftPackets, HardPackets     uint64
	SoftAddSecs, HardAddSecs, SoftUseSecs, HardUseSecs uint64
}

type lifetimeCur struct { // struct xfrm_lifetime_cur, 32 bytes
	Bytes, Packets, AddTime, UseTime uint64
}

type stats struct { // struct xfrm_stats, 12 bytes
	ReplayWindow, Replay, IntegrityFailed uint32
}

type usersaInfo struct { // struct xfrm_usersa_info, 224 bytes
	Sel          selector
	ID           id
	Saddr        address
	Lft          lifetimeCfg
	Curlft       lifetimeCur
	Stats        stats
	Seq          uint32
	Reqid        uint32
	Family       uint16
	Mode         uint8
	ReplayWindow uint8
	Flags        uint8
	_            [7]byte
}

type usersaID struct { // struct xfrm_usersa_id, 24 bytes
	Daddr  address
	SPI    [4]byte
	Family uint16
	Proto  uint8
	_      [1]byte
}

type userpolicyInfo struct { // struct xfrm_userpolicy_info, 168 bytes
	Sel      selector
	Lft      lifetimeCfg
	Curlft   lifetimeCur
	Priority uint32
	Index    uint32
	Dir      uint8
	Action   uint8
	Flags    uint8
	Share    uint8
	_        [4]byte
}

type userpolicyID struct { // struct xfrm_userpolicy_id, 64 bytes
	Sel   selector
	Index uint32
	Dir   uint8
	_     [3]byte
}

type userTmpl struct { // struct xfrm_user_tmpl, 64 bytes
	ID                     id
	Family                 uint16
	_                      [2]byte
	Saddr                  address
	Reqid                  uint32
	Mode, Share, Optional  uint8
	_                      [1]byte
	Aalgos, Ealgos, Calgos uint32
}

type encapTmpl struct { // struct xfrm_encap_tmpl, 24 bytes
	Type         uint16
	Sport, Dport [2]byte
	_            [2]byte
	OA           address
}

type userExpire struct { // struct xfrm_user_expire, 232 bytes
	State usersaInfo
	Hard  uint8
	_     [7]byte
}

type userMapping struct { // struct xfrm_user_mapping, 64 bytes
	ID                 usersaID
	Reqid              uint32
	OldSaddr, NewSaddr address
	OldSport, NewSport [2]byte
}

type algoAEAD struct { // struct xfrm_algo_aead without the key, 72 bytes
	Name    [64]byte
	KeyBits uint32
	ICVBits uint32
}

type algo struct { // struct xfrm_algo without the key, 68 bytes
	Name    [64]byte
	KeyBits uint32
}

type algoAuth struct { // struct xfrm_algo_auth without the key, 72 bytes
	Name      [64]byte
	KeyBits   uint32
	TruncBits uint32
}

type replayState struct { // struct xfrm_replay_state, 12 bytes
	Oseq, Seq, Bitmap uint32
}

type replayStateESN struct { // struct xfrm_replay_state_esn without the bitmap, 24 bytes
	BmpLen, Oseq, Seq, OseqHi, SeqHi, ReplayWindow uint32
}

type usersaFlush struct{ Proto uint8 } // struct xfrm_usersa_flush, 1 byte

const (
	msgNewSA       = 0x10
	msgDelSA       = 0x11
	msgGetSA       = 0x12
	msgDelPolicy   = 0x14
	msgExpire      = 0x18
	msgUpdPolicy   = 0x19
	msgUpdSA       = 0x1a
	msgFlushSA     = 0x1c
	msgFlushPolicy = 0x1d
	msgMapping     = 0x26

	attrAlgCrypt     = 2
	attrEncap        = 4
	attrTmpl         = 5
	attrReplayVal    = 10
	attrLastUsed     = 15
	attrAlgAEAD      = 18
	attrAlgAuthTrunc = 20
	attrReplayESN    = 23

	policyIn    = 0
	policyOut   = 1
	policyFwd   = 2
	actionAllow = 0
	actionBlock = 1

	modeTunnel    = 1
	infinity      = ^uint64(0)
	groupExpire   = 2 // XFRMNLGRP_EXPIRE
	groupMapping  = 8 // XFRMNLGRP_MAPPING
	udpEncap      = 100
	udpEncapInUDP = 2 // UDP_ENCAP_ESPINUDP
	ipXfrmPolicy  = 17
	allAlgorithms = ^uint32(0)
	familyIPv4    = unix.AF_INET
	protoESP      = unix.IPPROTO_ESP
)

func encode(v any) []byte {
	b, err := binary.Append(nil, binary.NativeEndian, v)
	if err != nil {
		panic(err) // a struct with a field of variable size: a programming error
	}
	return b
}

func decode(b []byte, v any) bool {
	n, err := binary.Decode(b, binary.NativeEndian, v)
	return err == nil && n > 0
}
