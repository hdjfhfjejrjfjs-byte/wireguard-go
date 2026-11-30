package device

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
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/crypto/blake2s"
)

// WireGuard cookie MAC/XChaCha20-Poly1305 state, AllowedIPs radix trie, and
// Noise BLAKE2s HKDF / X25519 helpers backed by Rust (libhiddify_rs, crate hiddify-wg).

func rsTakeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func rsTakeError(buf C.HiddifyBuf, fallback string) error {
	msg := string(rsTakeBytes(buf))
	if msg == "" {
		msg = fallback
	}
	return errors.New(msg)
}

func rsBytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// --- CookieChecker & CookieGenerator (replaces cookie.go) ---

type rsCookieCheckerCore struct {
	handle C.uintptr_t
}

func freeCookieChecker(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_cookie_checker_free(h)
	}
}

type CookieChecker struct {
	sync.RWMutex
	core *rsCookieCheckerCore
}

func (st *CookieChecker) ensureCoreLocked() *rsCookieCheckerCore {
	if st.core == nil {
		h := C.hiddify_wg_cookie_checker_new()
		c := &rsCookieCheckerCore{handle: h}
		runtime.AddCleanup(c, freeCookieChecker, h)
		st.core = c
	}
	return st.core
}

func (st *CookieChecker) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	C.hiddify_wg_cookie_checker_init(c.handle, (*C.uint8_t)(unsafe.Pointer(&pk[0])))
	runtime.KeepAlive(c)
}

func (st *CookieChecker) CheckMAC1(msg []byte) bool {
	st.RLock()
	defer st.RUnlock()
	if st.core == nil {
		return false
	}
	mp, ml := rsBytesPtr(msg)
	ok := C.hiddify_wg_cookie_checker_check_mac1(st.core.handle, mp, ml) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieChecker) CheckMAC2(msg, src []byte) bool {
	st.RLock()
	defer st.RUnlock()
	if st.core == nil {
		return false
	}
	mp, ml := rsBytesPtr(msg)
	sp, sl := rsBytesPtr(src)
	ok := C.hiddify_wg_cookie_checker_check_mac2(st.core.handle, mp, ml, sp, sl, C.int64_t(time.Now().UnixNano())) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieChecker) CreateReply(
	msg []byte,
	recv uint32,
	src []byte,
) (*MessageCookieReply, error) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	mp, ml := rsBytesPtr(msg)
	sp, sl := rsBytesPtr(src)
	reply := new(MessageCookieReply)
	reply.Type = MessageCookieReplyType
	reply.Receiver = recv
	var oErr C.HiddifyBuf
	rc := C.hiddify_wg_cookie_checker_create_reply(
		c.handle, mp, ml, sp, sl, C.int64_t(time.Now().UnixNano()),
		(*C.uint8_t)(unsafe.Pointer(&reply.Nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&reply.Cookie[0])),
		&oErr,
	)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, rsTakeError(oErr, "create cookie reply failed")
	}
	return reply, nil
}

type rsCookieGenCore struct {
	handle C.uintptr_t
}

func freeCookieGen(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_cookie_gen_free(h)
	}
}

type CookieGenerator struct {
	sync.RWMutex
	core *rsCookieGenCore
}

func (st *CookieGenerator) ensureCoreLocked() *rsCookieGenCore {
	if st.core == nil {
		h := C.hiddify_wg_cookie_gen_new()
		c := &rsCookieGenCore{handle: h}
		runtime.AddCleanup(c, freeCookieGen, h)
		st.core = c
	}
	return st.core
}

func (st *CookieGenerator) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	C.hiddify_wg_cookie_gen_init(c.handle, (*C.uint8_t)(unsafe.Pointer(&pk[0])))
	runtime.KeepAlive(c)
}

func (st *CookieGenerator) ConsumeReply(msg *MessageCookieReply) bool {
	st.Lock()
	defer st.Unlock()
	if st.core == nil {
		return false
	}
	ok := C.hiddify_wg_cookie_gen_consume_reply(
		st.core.handle,
		(*C.uint8_t)(unsafe.Pointer(&msg.Nonce[0])),
		(*C.uint8_t)(unsafe.Pointer(&msg.Cookie[0])),
		C.int64_t(time.Now().UnixNano()),
	) != 0
	runtime.KeepAlive(st.core)
	return ok
}

func (st *CookieGenerator) AddMacs(msg []byte) {
	st.Lock()
	defer st.Unlock()
	c := st.ensureCoreLocked()
	mp, ml := rsBytesPtr(msg)
	C.hiddify_wg_cookie_gen_add_macs(c.handle, mp, ml, C.int64_t(time.Now().UnixNano()))
	runtime.KeepAlive(c)
}

// --- AllowedIPs Radix Trie (replaces allowedips.go) ---

type rsAllowedIPsCore struct {
	handle C.uintptr_t
}

func freeAllowedIPs(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_allowedips_free(h)
	}
}

type AllowedIPs struct {
	mu         sync.RWMutex
	core       *rsAllowedIPsCore
	peerToID   map[*Peer]uint64
	idToPeer   map[uint64]*Peer
	nextPeerID uint64

	peerByIPPacketFunc PeerByIPPacketFunc
	device             *Device
}

func (table *AllowedIPs) ensureCoreLocked() *rsAllowedIPsCore {
	if table.core == nil {
		h := C.hiddify_wg_allowedips_new()
		c := &rsAllowedIPsCore{handle: h}
		runtime.AddCleanup(c, freeAllowedIPs, h)
		table.core = c
		table.peerToID = make(map[*Peer]uint64)
		table.idToPeer = make(map[uint64]*Peer)
		table.nextPeerID = 1
	}
	return table.core
}

func (table *AllowedIPs) getOrAllocPeerIDLocked(peer *Peer) uint64 {
	if peer == nil {
		return 0
	}
	if id, ok := table.peerToID[peer]; ok {
		return id
	}
	id := table.nextPeerID
	table.nextPeerID++
	table.peerToID[peer] = id
	table.idToPeer[id] = peer
	return id
}

func (table *AllowedIPs) EntriesForPeer(peer *Peer, cb func(prefix netip.Prefix) bool) {
	table.mu.RLock()
	defer table.mu.RUnlock()
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	var out C.HiddifyBuf
	C.hiddify_wg_allowedips_entries_for_peer(table.core.handle, C.uint64_t(id), &out)
	runtime.KeepAlive(table.core)
	raw := rsTakeBytes(out)
	for off := 0; off+18 <= len(raw); off += 18 {
		isV6 := raw[off] != 0
		cidr := int(raw[off+1])
		var addr netip.Addr
		if isV6 {
			var b [16]byte
			copy(b[:], raw[off+2:off+18])
			addr = netip.AddrFrom16(b)
		} else {
			var b [4]byte
			copy(b[:], raw[off+2:off+6])
			addr = netip.AddrFrom4(b)
		}
		if !cb(netip.PrefixFrom(addr, cidr)) {
			return
		}
	}
}

func (table *AllowedIPs) Remove(prefix netip.Prefix, peer *Peer) {
	table.mu.Lock()
	defer table.mu.Unlock()
	var ipBytes []byte
	if prefix.Addr().Is6() {
		a := prefix.Addr().As16()
		ipBytes = a[:]
	} else if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		ipBytes = a[:]
	} else {
		panic(errors.New("removing unknown address type"))
	}
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	p, l := rsBytesPtr(ipBytes)
	C.hiddify_wg_allowedips_remove(table.core.handle, p, l, C.uint8_t(prefix.Bits()), C.uint64_t(id))
	runtime.KeepAlive(table.core)
}

func (table *AllowedIPs) setPeerPrefixes(peer *Peer, prefixes []netip.Prefix) {
	table.mu.Lock()
	defer table.mu.Unlock()
	table.removeByPeerLocked(peer)
	for _, prefix := range prefixes {
		table.insertLocked(prefix, peer)
	}
}

func (table *AllowedIPs) RemoveByPeer(peer *Peer) {
	table.mu.Lock()
	defer table.mu.Unlock()
	table.removeByPeerLocked(peer)
}

func (table *AllowedIPs) removeByPeerLocked(peer *Peer) {
	if table.core == nil || peer == nil {
		return
	}
	id, ok := table.peerToID[peer]
	if !ok {
		return
	}
	C.hiddify_wg_allowedips_remove_by_peer(table.core.handle, C.uint64_t(id))
	runtime.KeepAlive(table.core)
	delete(table.peerToID, peer)
	delete(table.idToPeer, id)
}

func (table *AllowedIPs) Insert(prefix netip.Prefix, peer *Peer) {
	table.mu.Lock()
	defer table.mu.Unlock()
	table.insertLocked(prefix, peer)
}

func (table *AllowedIPs) insertLocked(prefix netip.Prefix, peer *Peer) {
	var ipBytes []byte
	if prefix.Addr().Is6() {
		a := prefix.Addr().As16()
		ipBytes = a[:]
	} else if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		ipBytes = a[:]
	} else {
		panic(errors.New("inserting unknown address type"))
	}
	c := table.ensureCoreLocked()
	id := table.getOrAllocPeerIDLocked(peer)
	p, l := rsBytesPtr(ipBytes)
	C.hiddify_wg_allowedips_insert(c.handle, p, l, C.uint8_t(prefix.Bits()), C.uint64_t(id))
	runtime.KeepAlive(c)
}

func (table *AllowedIPs) LookupFromPacket(src, dst netip.Addr, ipPkt []byte) *Peer {
	table.mu.RLock()
	if f := table.peerByIPPacketFunc; f != nil {
		device := table.device
		table.mu.RUnlock()

		if pubk, ok := f(src, dst, ipPkt); ok {
			return device.LookupPeer(pubk)
		}
		return nil
	}
	defer table.mu.RUnlock()
	switch {
	case dst.Is6():
		a := dst.As16()
		return table.lookupLocked(a[:])
	case dst.Is4():
		a := dst.As4()
		return table.lookupLocked(a[:])
	default:
		panic(errors.New("looking up unknown address type"))
	}
}

func (table *AllowedIPs) Lookup(ip []byte) *Peer {
	table.mu.RLock()
	defer table.mu.RUnlock()
	return table.lookupLocked(ip)
}

func (table *AllowedIPs) lookupLocked(ip []byte) *Peer {
	if len(ip) != net.IPv4len && len(ip) != net.IPv6len {
		panic(errors.New("looking up unknown address type"))
	}
	if table.core == nil {
		return nil
	}
	p, l := rsBytesPtr(ip)
	id := uint64(C.hiddify_wg_allowedips_lookup(table.core.handle, p, l))
	runtime.KeepAlive(table.core)
	if id == 0 {
		return nil
	}
	return table.idToPeer[id]
}

func (peer *Peer) AllowedPeerSourceIP(src netip.Addr) bool {
	if f := peer.state.testAllowedIP.Load(); f != nil {
		return (*f)(src)
	}

	table := &peer.device.allowedips
	table.mu.RLock()
	defer table.mu.RUnlock()
	switch {
	case src.Is6():
		a := src.As16()
		return table.lookupLocked(a[:]) == peer
	case src.Is4():
		a := src.As4()
		return table.lookupLocked(a[:]) == peer
	}
	return false
}

var fakePeer Peer

func mkIPInCIDRsTestFunc(cidrs []netip.Prefix) func(netip.Addr) bool {
	if len(cidrs) == 0 {
		return func(netip.Addr) bool { return false }
	}
	if len(cidrs) == 1 {
		return func(addr netip.Addr) bool { return cidrs[0].Contains(addr) }
	}
	if len(cidrs) <= 4 {
		return func(addr netip.Addr) bool {
			for _, c := range cidrs {
				if c.Contains(addr) {
					return true
				}
			}
			return false
		}
	}
	var a AllowedIPs
	for _, c := range cidrs {
		a.Insert(c, &fakePeer)
	}
	return func(addr netip.Addr) bool {
		switch {
		case addr.Is4():
			b := addr.As4()
			return a.Lookup(b[:]) == &fakePeer
		default:
			b := addr.As16()
			return a.Lookup(b[:]) == &fakePeer
		}
	}
}

// --- Noise KDF & X25519 helpers (replaces noise-helpers.go) ---

func HMAC1(sum *[blake2s.Size]byte, key, in0 []byte) {
	kp, kl := rsBytesPtr(key)
	p0, l0 := rsBytesPtr(in0)
	C.hiddify_wg_hmac1(kp, kl, p0, l0, (*C.uint8_t)(unsafe.Pointer(&sum[0])))
}

func HMAC2(sum *[blake2s.Size]byte, key, in0, in1 []byte) {
	kp, kl := rsBytesPtr(key)
	p0, l0 := rsBytesPtr(in0)
	p1, l1 := rsBytesPtr(in1)
	C.hiddify_wg_hmac2(kp, kl, p0, l0, p1, l1, (*C.uint8_t)(unsafe.Pointer(&sum[0])))
}

func KDF1(t0 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf1(kp, kl, ip, il, (*C.uint8_t)(unsafe.Pointer(&t0[0])))
}

func KDF2(t0, t1 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf2(kp, kl, ip, il,
		(*C.uint8_t)(unsafe.Pointer(&t0[0])),
		(*C.uint8_t)(unsafe.Pointer(&t1[0])))
}

func KDF3(t0, t1, t2 *[blake2s.Size]byte, key, input []byte) {
	kp, kl := rsBytesPtr(key)
	ip, il := rsBytesPtr(input)
	C.hiddify_wg_kdf3(kp, kl, ip, il,
		(*C.uint8_t)(unsafe.Pointer(&t0[0])),
		(*C.uint8_t)(unsafe.Pointer(&t1[0])),
		(*C.uint8_t)(unsafe.Pointer(&t2[0])))
}

func isZero(val []byte) bool {
	acc := 1
	for _, b := range val {
		acc &= subtle.ConstantTimeByteEq(b, 0)
	}
	return acc == 1
}

func setZero(arr []byte) {
	for i := range arr {
		arr[i] = 0
	}
}

func (sk *NoisePrivateKey) clamp() {
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
}

func newPrivateKey() (sk NoisePrivateKey, err error) {
	_, err = rand.Read(sk[:])
	sk.clamp()
	return
}

func (sk *NoisePrivateKey) publicKey() (pk NoisePublicKey) {
	C.hiddify_wg_x25519_pubkey(
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		(*C.uint8_t)(unsafe.Pointer(&pk[0])),
	)
	return
}

var errInvalidPublicKey = errors.New("invalid public key")

func (sk *NoisePrivateKey) sharedSecret(pk NoisePublicKey) (ss [NoisePublicKeySize]byte, err error) {
	if C.hiddify_wg_x25519_shared_secret(
		(*C.uint8_t)(unsafe.Pointer(&sk[0])),
		(*C.uint8_t)(unsafe.Pointer(&pk[0])),
		(*C.uint8_t)(unsafe.Pointer(&ss[0])),
	) != 0 {
		return ss, errInvalidPublicKey
	}
	return ss, nil
}
