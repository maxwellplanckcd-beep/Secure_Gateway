package message

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The testdata files are real strongSwan 6.0.7 messages from the Phase A1 reference session
// (testdata/ref/nat-rsa.pcapng): the six IKE messages, plus the decrypted payload chains of
// the two IKE_AUTH messages (decrypted with the keys from testdata/ref/nat-rsa.charon.log).

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func payloadTypes(ps []Payload) []PayloadType {
	var ts []PayloadType
	for _, p := range ps {
		ts = append(ts, p.Type())
	}
	return ts
}

func notifyTypes(ps []Payload) []NotifyType {
	var ns []NotifyType
	for _, p := range ps {
		if n, ok := p.(*Notify); ok {
			ns = append(ns, n.NotifyType)
		}
	}
	return ns
}

// find returns the first payload of type T in ps.
func find[T Payload](t *testing.T, ps []Payload) T {
	t.Helper()
	for _, p := range ps {
		if q, ok := p.(T); ok {
			return q
		}
	}
	var zero T
	t.Fatalf("no %T payload", zero)
	return zero
}

// ---------------------------------------------------------------------------------------------
// Header (works already: header.go is complete)

func TestHeader(t *testing.T) {
	req, err := ParseHeader(readTestdata(t, "ike_sa_init_req.bin"))
	if err != nil {
		t.Fatal(err)
	}
	want := Header{
		SPIi:        [8]byte(mustHex(t, "e6c0c6a239396b7a")),
		NextPayload: PayloadSA,
		Version:     0x20,
		Exchange:    ExchangeIKESAInit,
		Flags:       FlagInitiator,
		MessageID:   0,
		Length:      264,
	}
	if req != want {
		t.Errorf("IKE_SA_INIT request header\n got %+v\nwant %+v", req, want)
	}

	resp, err := ParseHeader(readTestdata(t, "ike_sa_init_resp.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.SPIr != [8]byte(mustHex(t, "ec7df426b8346e39")) || !resp.IsResponse() || resp.IsInitiator() {
		t.Errorf("IKE_SA_INIT response header: %+v", resp)
	}

	if _, err := ParseHeader(make([]byte, HeaderLen-1)); !errors.Is(err, ErrTruncated) {
		t.Errorf("27-byte header: got %v, want ErrTruncated", err)
	}
}

// ---------------------------------------------------------------------------------------------
// Golden messages: decode, then re-encode byte for byte. Passes after A2-1, A2-2 and the
// payloads each message contains.

func TestGoldenRoundTrip(t *testing.T) {
	for _, name := range []string{
		"ike_auth_req_frag1.bin", "ike_auth_req_frag2.bin", // need A2-1, A2-2, A2-3
		"ike_auth_resp_frag1.bin", "ike_auth_resp_frag2.bin",
		"ike_sa_init_req.bin", "ike_sa_init_resp.bin", // also need A2-4, A2-5
	} {
		t.Run(name, func(t *testing.T) {
			raw := readTestdata(t, name)
			m, err := Decode(raw)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			out, err := m.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !bytes.Equal(out, raw) {
				t.Fatalf("re-encoded message differs (got %d bytes, want %d)", len(out), len(raw))
			}
		})
	}
}

// TestGoldenIKESAInit checks the decoded content against what strongSwan logged:
//
//	request:  [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(REDIR_SUP) ]
//	response: [ SA KE No N(NATD_S_IP) N(NATD_D_IP) CERTREQ N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]
func TestGoldenIKESAInit(t *testing.T) {
	wantSA := &SA{Proposals: []Proposal{{
		Number:   1,
		Protocol: ProtocolIKE,
		SPI:      []byte{},
		Transforms: []Transform{
			{Type: TransformENCR, ID: EncrAESGCM16, Attributes: []Attribute{{Type: AttrKeyLength, TV: true, Value: []byte{0x00, 0x80}}}},
			{Type: TransformPRF, ID: PRFHMACSHA2_256},
			{Type: TransformKE, ID: KEECP256},
		},
	}}}

	t.Run("request", func(t *testing.T) {
		m, err := Decode(readTestdata(t, "ike_sa_init_req.bin"))
		if err != nil {
			t.Fatal(err)
		}
		wantTypes := []PayloadType{PayloadSA, PayloadKE, PayloadNonce, PayloadNotify, PayloadNotify, PayloadNotify, PayloadNotify, PayloadNotify}
		if got := payloadTypes(m.Payloads); !reflect.DeepEqual(got, wantTypes) {
			t.Fatalf("payloads %v, want %v", got, wantTypes)
		}
		wantNotify := []NotifyType{NotifyNATDetectionSourceIP, NotifyNATDetectionDestinationIP,
			NotifyIKEv2FragmentationSupported, NotifySignatureHashAlgorithms, NotifyRedirectSupported}
		if got := notifyTypes(m.Payloads); !reflect.DeepEqual(got, wantNotify) {
			t.Errorf("notify types %v, want %v", got, wantNotify)
		}
		if sa := find[*SA](t, m.Payloads); !reflect.DeepEqual(sa, wantSA) {
			t.Errorf("SA\n got %+v\nwant %+v", sa, wantSA)
		}
		if ke := find[*KE](t, m.Payloads); ke.Group != KEECP256 || len(ke.Data) != 64 {
			t.Errorf("KE: group %d, %d bytes; want group 19, 64 bytes (X‖Y of P-256)", ke.Group, len(ke.Data))
		}
		if n := find[*Nonce](t, m.Payloads); len(n.Data) != 32 {
			t.Errorf("nonce %d bytes, want 32", len(n.Data))
		}
		// NAT detection hashes are SHA-1: 20 bytes each.
		for _, p := range m.Payloads {
			if n, ok := p.(*Notify); ok && (n.NotifyType == NotifyNATDetectionSourceIP || n.NotifyType == NotifyNATDetectionDestinationIP) && len(n.Data) != 20 {
				t.Errorf("%v: %d bytes of data, want 20", n.NotifyType, len(n.Data))
			}
		}
	})

	t.Run("response", func(t *testing.T) {
		m, err := Decode(readTestdata(t, "ike_sa_init_resp.bin"))
		if err != nil {
			t.Fatal(err)
		}
		wantTypes := []PayloadType{PayloadSA, PayloadKE, PayloadNonce, PayloadNotify, PayloadNotify, PayloadCertReq, PayloadNotify, PayloadNotify, PayloadNotify, PayloadNotify}
		if got := payloadTypes(m.Payloads); !reflect.DeepEqual(got, wantTypes) {
			t.Fatalf("payloads %v, want %v", got, wantTypes)
		}
		wantNotify := []NotifyType{NotifyNATDetectionSourceIP, NotifyNATDetectionDestinationIP,
			NotifyIKEv2FragmentationSupported, NotifySignatureHashAlgorithms, NotifyChildlessIKEv2Supported, NotifyMultipleAuthSupported}
		if got := notifyTypes(m.Payloads); !reflect.DeepEqual(got, wantNotify) {
			t.Errorf("notify types %v, want %v", got, wantNotify)
		}
		if sa := find[*SA](t, m.Payloads); !reflect.DeepEqual(sa, wantSA) {
			t.Errorf("SA\n got %+v\nwant %+v", sa, wantSA)
		}
		// Two SHA-1 hashes: the reference SeGW trusts vendor-root and operator-root.
		if cr := find[*CertReq](t, m.Payloads); cr.Encoding != CertX509Signature || len(cr.Data) != 40 {
			t.Errorf("CERTREQ: encoding %d, %d bytes; want 4, 40", cr.Encoding, len(cr.Data))
		}
	})
}

// TestGoldenIKEAuthFragments checks the four SKF fragments (RFC 7383).
func TestGoldenIKEAuthFragments(t *testing.T) {
	for _, c := range []struct {
		name          string
		number, total uint16
		firstInner    PayloadType
		bodyLen       int
	}{
		{"ike_auth_req_frag1.bin", 1, 2, PayloadIDi, 1212},
		{"ike_auth_req_frag2.bin", 2, 2, PayloadNone, 946},
		{"ike_auth_resp_frag1.bin", 1, 2, PayloadIDr, 1212},
		{"ike_auth_resp_frag2.bin", 2, 2, PayloadNone, 59},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := Decode(readTestdata(t, c.name))
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Payloads) != 1 {
				t.Fatalf("%d payloads, want 1 (SKF)", len(m.Payloads))
			}
			f, ok := m.Payloads[0].(*EncryptedFragment)
			if !ok {
				t.Fatalf("payload is %T, want *EncryptedFragment", m.Payloads[0])
			}
			if f.Number != c.number || f.Total != c.total || f.FirstInner != c.firstInner || len(f.Body) != c.bodyLen {
				t.Errorf("got fragment %d/%d firstInner %v body %d bytes; want %d/%d %v %d",
					f.Number, f.Total, f.FirstInner, len(f.Body), c.number, c.total, c.firstInner, c.bodyLen)
			}
		})
	}
}

// TestGoldenIKEAuthInner decodes the decrypted IKE_AUTH payload chains. strongSwan logged:
//
//	request:  [ IDi CERT CERT N(INIT_CONTACT) CERTREQ IDr AUTH CPRQ(ADDR DNS) SA TSi TSr N(MOBIKE_SUP) N(NO_ADD_ADDR) N(MULT_AUTH) N(EAP_ONLY) N(MSG_ID_SYN_SUP) ]
//	response: [ IDr CERT AUTH CPRP(ADDR) SA TSi TSr N(MOBIKE_SUP) N(ADD_4_ADDR) ]
func TestGoldenIKEAuthInner(t *testing.T) {
	anyTS := TrafficSelector{TSType: TSIPv4AddrRange, StartPort: 0, EndPort: 65535}
	core := anyTS
	core.StartAddr, core.EndAddr = netip.MustParseAddr("172.16.0.0"), netip.MustParseAddr("172.16.0.255")

	t.Run("request", func(t *testing.T) {
		raw := readTestdata(t, "ike_auth_req_inner.bin")
		ps, err := DecodePayloads(PayloadIDi, raw)
		if err != nil {
			t.Fatal(err)
		}
		first, out, err := EncodePayloads(ps)
		if err != nil || first != PayloadIDi || !bytes.Equal(out, raw) {
			t.Fatalf("round trip: first %v, err %v, identical %v", first, err, bytes.Equal(out, raw))
		}
		wantTypes := []PayloadType{PayloadIDi, PayloadCert, PayloadCert, PayloadNotify, PayloadCertReq, PayloadIDr,
			PayloadAuth, PayloadCP, PayloadSA, PayloadTSi, PayloadTSr,
			PayloadNotify, PayloadNotify, PayloadNotify, PayloadNotify, PayloadNotify}
		if got := payloadTypes(ps); !reflect.DeepEqual(got, wantTypes) {
			t.Fatalf("payloads %v, want %v", got, wantTypes)
		}
		if id := ps[0].(*ID); id.IDType != IDFQDN || string(id.Data) != "henb-0001.vendor.test" {
			t.Errorf("IDi: type %d %q", id.IDType, id.Data)
		}
		if id := ps[5].(*ID); string(id.Data) != "segw.operator.test" {
			t.Errorf("IDr (the SeGW identity the HeNB expects): %q", id.Data)
		}
		if c := ps[1].(*Cert); c.Encoding != CertX509Signature || len(c.Data) == 0 {
			t.Errorf("first CERT: encoding %d, %d bytes", c.Encoding, len(c.Data))
		}
		if a := find[*Auth](t, ps); a.Method != AuthDigitalSignature {
			t.Errorf("AUTH method %d, want 14 (RFC 7427)", a.Method)
		}
		wantCP := &CP{CFGType: CFGRequest, Attributes: []CPAttribute{
			{Type: CPInternalIP4Address, Value: []byte{}}, {Type: CPInternalIP4DNS, Value: []byte{}}}}
		if cp := find[*CP](t, ps); !reflect.DeepEqual(cp, wantCP) {
			t.Errorf("CP\n got %+v\nwant %+v", cp, wantCP)
		}
		wantSA := &SA{Proposals: []Proposal{{Number: 1, Protocol: ProtocolESP, SPI: mustHex(t, "cbe8d635"),
			Transforms: []Transform{
				{Type: TransformENCR, ID: EncrAESGCM16, Attributes: []Attribute{{Type: AttrKeyLength, TV: true, Value: []byte{0x00, 0x80}}}},
				{Type: TransformESN, ID: ESNNo},
			}}}}
		if sa := find[*SA](t, ps); !reflect.DeepEqual(sa, wantSA) {
			t.Errorf("SA\n got %+v\nwant %+v", sa, wantSA)
		}
		all := anyTS
		all.StartAddr, all.EndAddr = netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
		if ts := ps[9].(*TS); !ts.Initiator || !reflect.DeepEqual(ts.Selectors, []TrafficSelector{all}) {
			t.Errorf("TSi %+v", ts)
		}
		if ts := ps[10].(*TS); ts.Initiator || !reflect.DeepEqual(ts.Selectors, []TrafficSelector{core}) {
			t.Errorf("TSr %+v", ts)
		}
	})

	t.Run("response", func(t *testing.T) {
		raw := readTestdata(t, "ike_auth_resp_inner.bin")
		ps, err := DecodePayloads(PayloadIDr, raw)
		if err != nil {
			t.Fatal(err)
		}
		first, out, err := EncodePayloads(ps)
		if err != nil || first != PayloadIDr || !bytes.Equal(out, raw) {
			t.Fatalf("round trip: first %v, err %v, identical %v", first, err, bytes.Equal(out, raw))
		}
		wantTypes := []PayloadType{PayloadIDr, PayloadCert, PayloadAuth, PayloadCP, PayloadSA, PayloadTSi, PayloadTSr, PayloadNotify, PayloadNotify}
		if got := payloadTypes(ps); !reflect.DeepEqual(got, wantTypes) {
			t.Fatalf("payloads %v, want %v", got, wantTypes)
		}
		wantCP := &CP{CFGType: CFGReply, Attributes: []CPAttribute{{Type: CPInternalIP4Address, Value: []byte{10, 200, 0, 1}}}}
		if cp := find[*CP](t, ps); !reflect.DeepEqual(cp, wantCP) {
			t.Errorf("CP: the SeGW must hand out 10.200.0.1\n got %+v\nwant %+v", cp, wantCP)
		}
		narrowed := anyTS
		narrowed.StartAddr, narrowed.EndAddr = netip.MustParseAddr("10.200.0.1"), netip.MustParseAddr("10.200.0.1")
		if ts := ps[5].(*TS); !reflect.DeepEqual(ts.Selectors, []TrafficSelector{narrowed}) {
			t.Errorf("TSi must be narrowed to the inner address: %+v", ts.Selectors)
		}
		if ts := ps[6].(*TS); !reflect.DeepEqual(ts.Selectors, []TrafficSelector{core}) {
			t.Errorf("TSr %+v", ts.Selectors)
		}
	})
}

// ---------------------------------------------------------------------------------------------
// Payloads that don't occur in the reference session: encode, decode, compare.

func TestRoundTripOtherPayloads(t *testing.T) {
	for _, p := range []Payload{
		&Delete{Protocol: ProtocolIKE, SPISize: 0},                                             // delete the IKE SA (A2-8)
		&Delete{Protocol: ProtocolESP, SPISize: 4, SPIs: [][]byte{{1, 2, 3, 4}, {5, 6, 7, 8}}}, // delete two Child SAs
		&VendorID{Data: []byte("vendor")},                                                      // works already
		&Unknown{PayloadType: 200, Body: []byte("skipped")},                                    // works already
		&TS{Initiator: true, Selectors: []TrafficSelector{{TSType: TSIPv6AddrRange, IPProtocol: 17, // IPv6 selector (A2-7)
			StartPort: 4500, EndPort: 4500, StartAddr: netip.MustParseAddr("2001:db8::1"), EndAddr: netip.MustParseAddr("2001:db8::ff")}}},
	} {
		t.Run(p.Type().String(), func(t *testing.T) {
			first, b, err := EncodePayloads([]Payload{p})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			ps, err := DecodePayloads(first, b)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(ps) != 1 || !reflect.DeepEqual(ps[0], p) {
				t.Errorf("round trip\n got %#v\nwant %#v", ps, p)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------
// Malformed input: every case must return the right error, and none may panic.

// rawMessage builds a message from a header (first payload type) and raw payload bytes,
// with a correct Length field.
func rawMessage(first PayloadType, payloads []byte) []byte {
	b := make([]byte, HeaderLen, HeaderLen+len(payloads))
	b = append(b, payloads...)
	Header{NextPayload: first, Version: 0x20, Exchange: ExchangeIKESAInit, Length: uint32(len(b))}.put(b)
	return b
}

func TestDecodeMalformed(t *testing.T) {
	golden := readTestdata(t, "ike_sa_init_req.bin")
	withByte := func(b []byte, i int, v byte) []byte { c := bytes.Clone(b); c[i] = v; return c }

	for _, c := range []struct {
		name string
		in   []byte
		want error
	}{
		{"empty", nil, ErrTruncated},
		{"header cut short", golden[:HeaderLen-1], ErrTruncated},
		{"IKEv1 major version", withByte(golden, 17, 0x10), ErrUnsupportedVersion},
		{"extra byte after message", append(bytes.Clone(golden), 0), ErrBadLength},
		{"message cut short", golden[:len(golden)-1], ErrBadLength},
		{"payload length below 4", withByte(withByte(golden, 30, 0), 31, 3), ErrBadLength},
		{"payload length past the end", withByte(withByte(golden, 30, 0xff), 31, 0xff), ErrBadLength},
		{"first payload missing", rawMessage(PayloadSA, nil), ErrTruncated},
		{"KE body too short", rawMessage(PayloadKE, []byte{0, 0, 0, 6, 0, 19}), ErrTruncated},
		{"Notify SPI past the end", rawMessage(PayloadNotify, []byte{0, 0, 0, 8, 3, 4, 0x40, 0x00}), ErrBadLength},
		{"SA proposal length past the end", rawMessage(PayloadSA, []byte{0, 0, 0, 12, 0, 0, 0, 99, 1, 1, 0, 0}), ErrBadLength},
		{"TS with wrong selector length", rawMessage(PayloadTSi, []byte{0, 0, 0, 20, 1, 0, 0, 0, 7, 0, 0, 12, 0, 0, 0xff, 0xff, 1, 2, 3, 4}), ErrBadLength},
		{"Delete with missing SPI bytes", rawMessage(PayloadDelete, []byte{0, 0, 0, 10, 3, 4, 0, 1, 1, 2}), ErrBadLength},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode(c.in)
			if !errors.Is(err, c.want) {
				t.Errorf("got %v, want an error wrapping %v", err, c.want)
			}
		})
	}

	t.Run("unknown critical payload", func(t *testing.T) {
		_, err := Decode(rawMessage(200, []byte{0, 0x80, 0, 4}))
		var uc *UnsupportedCriticalPayloadError
		if !errors.As(err, &uc) || uc.Type != 200 {
			t.Errorf("got %v, want UnsupportedCriticalPayloadError{Type: 200}", err)
		}
	})
	t.Run("unknown non-critical payload is kept", func(t *testing.T) {
		m, err := Decode(rawMessage(200, []byte{0, 0, 0, 6, 'h', 'i'}))
		if err != nil {
			t.Fatal(err)
		}
		if u, ok := m.Payloads[0].(*Unknown); !ok || u.PayloadType != 200 || string(u.Body) != "hi" {
			t.Errorf("got %#v", m.Payloads[0])
		}
	})
}

// TestDecodePayloadsEnd checks how a payload chain ends: SK is always the last payload and its
// Next Payload byte names the first payload INSIDE it; nothing may follow the last payload.
func TestDecodePayloadsEnd(t *testing.T) {
	nonce := &Nonce{Data: []byte{9, 9}}
	sk := &Encrypted{FirstInner: PayloadIDi, Body: []byte{1, 2, 3, 4}}
	for _, c := range []struct {
		name  string
		first PayloadType
		in    []byte
		want  []Payload
		err   error
	}{
		{"SK alone", PayloadSK, []byte{35, 0, 0, 8, 1, 2, 3, 4}, []Payload{sk}, nil},
		{"SK after another payload", PayloadNonce, []byte{46, 0, 0, 6, 9, 9, 35, 0, 0, 8, 1, 2, 3, 4}, []Payload{nonce, sk}, nil},
		{"bytes after the last payload", PayloadNonce, []byte{0, 0, 0, 6, 9, 9, 0xff}, nil, ErrBadLength},
		{"bytes after SK", PayloadSK, []byte{35, 0, 0, 8, 1, 2, 3, 4, 0xff}, nil, ErrBadLength},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := DecodePayloads(c.first, c.in)
			if !errors.Is(err, c.err) {
				t.Fatalf("error %v, want %v", err, c.err)
			}
			if err == nil && !reflect.DeepEqual(got, c.want) {
				t.Errorf("\n got %+v\nwant %+v", got, c.want)
			}
		})
	}
}

func TestEncodeRules(t *testing.T) {
	t.Run("SK must be last", func(t *testing.T) {
		_, _, err := EncodePayloads([]Payload{&Encrypted{FirstInner: PayloadIDi}, &Nonce{Data: []byte{1}}})
		if err == nil {
			t.Error("encoded an SK payload that is not the last one")
		}
	})
	t.Run("Encode computes Next Payload and Length", func(t *testing.T) {
		m := &Message{Header: Header{Version: 0x20, NextPayload: PayloadAuth, Length: 9999},
			Payloads: []Payload{&Nonce{Data: []byte{1, 2, 3}}}}
		b, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		h, _ := ParseHeader(b)
		if h.NextPayload != PayloadNonce || int(h.Length) != len(b) || len(b) != HeaderLen+4+3 {
			t.Errorf("header %+v, %d bytes", h, len(b))
		}
	})
}

// ---------------------------------------------------------------------------------------------
// Fuzzing: go test -fuzz=FuzzDecode -fuzztime=10m ./internal/ike/message
//
// Whatever the input: Decode must not panic, and anything it accepts must re-encode, and
// decoding that encoding must give the same bytes again.

func FuzzDecode(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "ike_*.bin"))
	for _, name := range files {
		if b, err := os.ReadFile(name); err == nil {
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := Decode(in)
		if err != nil {
			return
		}
		once, err := m.Encode()
		if err != nil {
			t.Fatalf("decoded but cannot re-encode: %v", err)
		}
		m2, err := Decode(once)
		if err != nil {
			t.Fatalf("own encoding does not decode: %v", err)
		}
		twice, err := m2.Encode()
		if err != nil || !bytes.Equal(once, twice) {
			t.Fatalf("encoding is not stable: %v", err)
		}
	})
}
