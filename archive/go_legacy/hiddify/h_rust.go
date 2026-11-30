package hiddify

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
	"unsafe"
)

// The QUIC Initial builder, the AmneziaWG-syntax template expansion and the fake packet sequence
// run in Rust (libhiddify_rs, crate hiddify-wg), shared with the AmneziaWG <qi> tag.

// NoiseModeRaw makes the fake packets plain random bytes of Size, with no header, as Xray's
// random noise and AmneziaWG's junk packets.
const NoiseModeRaw = "raw"

const quicMinInitialSize = 1200

// FakePacket is one packet to send before a handshake initiation.
type FakePacket struct {
	Data []byte
	// NoModify sends it as is, without the bind's changes (the reserved bytes of WARP).
	NoModify bool
	// Delay is the wait before the next packet.
	Delay time.Duration
}

func takeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func takeError(buf C.HiddifyBuf, fallback string) error {
	msg := string(takeBytes(buf))
	if msg == "" {
		msg = fallback
	}
	return errors.New(msg)
}

func bytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func stringPtr(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

func packStrings(items []string) []byte {
	packed := binary.NativeEndian.AppendUint32(nil, uint32(len(items)))
	for _, s := range items {
		packed = binary.NativeEndian.AppendUint32(packed, uint32(len(s)))
		packed = append(packed, s...)
	}
	return packed
}

func unixNow() C.uint32_t {
	return C.uint32_t(uint32(time.Now().Unix()))
}

// Build returns the fake packets to send before a handshake initiation: the Packets templates in
// order, then Count packets of the mode. The device and the WARP scanner's probe both send these,
// so a probe looks like the device's handshake.
func (o FakePacketOptions) Build() ([]FakePacket, error) {
	o = o.WithPreset()
	if !o.Enabled {
		return nil, nil
	}
	templates := packStrings(o.Packets)
	tp, tl := bytesPtr(templates)
	mp, ml := stringPtr(o.Mode)
	sp, sl := stringPtr(o.SNI)
	hp, hl := bytesPtr(o.Header)
	var noModify C.uint8_t
	if o.NoModify {
		noModify = 1
	}
	var oBuf, oErr C.HiddifyBuf
	rc := C.hiddify_wg_build_fake_packets(1,
		C.int32_t(o.Count.From), C.int32_t(o.Count.To),
		C.int32_t(o.Size.From), C.int32_t(o.Size.To),
		C.int32_t(o.Delay.From), C.int32_t(o.Delay.To),
		mp, ml, tp, tl, sp, sl, hp, hl, noModify, unixNow(), &oBuf, &oErr)
	if rc != 0 {
		return nil, takeError(oErr, "fake packets failed")
	}
	raw := takeBytes(oBuf)
	if len(raw) < 4 {
		return nil, nil
	}
	n := int(binary.NativeEndian.Uint32(raw))
	raw = raw[4:]
	if n == 0 {
		return nil, nil
	}
	packets := make([]FakePacket, 0, n)
	for i := 0; i < n; i++ {
		if len(raw) < 13 {
			return nil, errors.New("fake packets: truncated result")
		}
		noMod := raw[0] != 0
		delay := int64(binary.NativeEndian.Uint64(raw[1:9]))
		size := int(binary.NativeEndian.Uint32(raw[9:13]))
		raw = raw[13:]
		if len(raw) < size {
			return nil, errors.New("fake packets: truncated result")
		}
		data := make([]byte, size)
		copy(data, raw[:size])
		raw = raw[size:]
		packets = append(packets, FakePacket{Data: data, NoModify: noMod, Delay: time.Duration(delay) * time.Millisecond})
	}
	return packets, nil
}

// Validate reports a template that cannot be expanded, when the config is read.
func (o FakePacketOptions) Validate() error {
	o = o.WithPreset()
	templates := packStrings(o.Packets)
	tp, tl := bytesPtr(templates)
	var oErr C.HiddifyBuf
	if C.hiddify_wg_validate_fake_templates(tp, tl, unixNow(), &oErr) != 0 {
		return takeError(oErr, "noise packet: invalid template")
	}
	return nil
}

// ExpandPacket builds a packet from a template in the AmneziaWG I1–I5 syntax, so the special
// packets of AmneziaWG configs work in plain WireGuard noise too:
//
//	<b 0xHEX>  these bytes
//	<r N>      N random bytes
//	<rc N>     N random letters and digits
//	<rd N>     N random digits
//	<t>        the Unix time, 4 bytes big-endian
//	<qi SNI>   a QUIC Initial with a ClientHello for SNI (www.google.com when empty)
func ExpandPacket(template string) ([]byte, error) {
	p, l := stringPtr(template)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_wg_expand_packet(p, l, unixNow(), &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "empty packet")
	}
	return takeBytes(oBuf), nil
}

// QUICInitialPackets returns count client Initial packets of one connection to sni (RFC 9000,
// RFC 9001): the first carries the ClientHello, the others PING frames, as retransmissions would.
func QUICInitialPackets(sni string, count int) ([][]byte, error) {
	if count <= 0 {
		return nil, nil
	}
	p, l := stringPtr(sni)
	var oBuf, oErr C.HiddifyBuf
	if C.hiddify_quic_initial_packets(p, l, C.ptrdiff_t(count), &oBuf, &oErr) != 0 {
		return nil, takeError(oErr, "QUIC Initial failed")
	}
	raw := takeBytes(oBuf)
	if len(raw) < 4 {
		return nil, fmt.Errorf("QUIC Initial: empty result")
	}
	n := int(binary.NativeEndian.Uint32(raw))
	raw = raw[4:]
	packets := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		size := int(binary.NativeEndian.Uint32(raw))
		packets = append(packets, append([]byte(nil), raw[4:4+size]...))
		raw = raw[4+size:]
	}
	return packets, nil
}

type quicKeys struct {
	key, iv, hp []byte
}

func quicClientInitialKeys(destinationID []byte) quicKeys {
	p, l := bytesPtr(destinationID)
	keys := quicKeys{key: make([]byte, 16), iv: make([]byte, 12), hp: make([]byte, 16)}
	C.hiddify_quic_client_initial_keys(p, l,
		(*C.uint8_t)(unsafe.Pointer(&keys.key[0])),
		(*C.uint8_t)(unsafe.Pointer(&keys.iv[0])),
		(*C.uint8_t)(unsafe.Pointer(&keys.hp[0])))
	return keys
}

func quicHeaderMask(hp []byte, sample []byte) ([]byte, error) {
	hpp, hpl := bytesPtr(hp)
	sp, sl := bytesPtr(sample)
	mask := make([]byte, 16)
	var oErr C.HiddifyBuf
	if C.hiddify_quic_header_mask(hpp, hpl, sp, sl, (*C.uint8_t)(unsafe.Pointer(&mask[0])), &oErr) != 0 {
		return nil, takeError(oErr, "crypto/aes: invalid key size")
	}
	return mask, nil
}
