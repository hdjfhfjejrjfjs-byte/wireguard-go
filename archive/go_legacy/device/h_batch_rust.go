package device

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/include
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"runtime"
	"unsafe"

	"golang.org/x/crypto/chacha20poly1305"
)

const rsWgAutoPadding = ^C.size_t(0)

// rsEncryptBatch encrypts an entire WireGuard outbound batch in one FFI call when all
// elements use Rust-backed AEAD keys, falling back transparently otherwise.
func (device *Device) rsEncryptBatch(elems []*QueueOutboundElement) {
	n := len(elems)
	if n == 0 {
		return
	}

	mtu := C.size_t(device.tun.mtu.Load())
	msgType := C.uint32_t(messageTransportType())

	var stackItems [128]C.HiddifyWgEncryptItem
	var items []C.HiddifyWgEncryptItem
	if n <= len(stackItems) {
		items = stackItems[:n]
	} else {
		items = make([]C.HiddifyWgEncryptItem, n)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	allRust := true
	for i, elem := range elems {
		rsAead, ok := elem.keypair.send.(*rsWgAEAD)
		if !ok || rsAead == nil || rsAead.core == nil {
			allRust = false
			break
		}
		dstSlice := elem.buffer[MessageEncapsulatingTransportSize:]
		pinner.Pin(&elem.buffer[0])
		var srcPtr *C.uint8_t
		if len(elem.packet) > 0 {
			pinner.Pin(&elem.packet[0])
			srcPtr = (*C.uint8_t)(unsafe.Pointer(&elem.packet[0]))
		}
		items[i] = C.HiddifyWgEncryptItem{
			aead_handle:  rsAead.core.h,
			msg_type:     msgType,
			remote_index: C.uint32_t(elem.keypair.remoteIndex),
			nonce:        C.uint64_t(elem.nonce),
			padding_size: rsWgAutoPadding,
			mtu:          mtu,
			src_ptr:      srcPtr,
			src_len:      C.size_t(len(elem.packet)),
			dst_ptr:      (*C.uint8_t)(unsafe.Pointer(&dstSlice[0])),
			dst_cap:      C.size_t(len(dstSlice)),
		}
	}

	if allRust {
		C.hiddify_wg_batch_encrypt(&items[0], C.size_t(n))
		for i, elem := range elems {
			outLen := int(items[i].out_len)
			if outLen < 0 {
				panic("chacha20poly1305: batch seal failed")
			}
			elem.packet = elem.buffer[:MessageEncapsulatingTransportSize+outLen]
			runtime.KeepAlive(elem.keypair)
		}
		return
	}

	// Fallback for non-Rust mock AEAD implementations.
	var paddingZeros [PaddingMultiple]byte
	var nonce [chacha20poly1305.NonceSize]byte
	for _, elem := range elems {
		header := elem.buffer[MessageEncapsulatingTransportSize : MessageEncapsulatingTransportSize+MessageTransportHeaderSize]
		binary.LittleEndian.PutUint32(header[0:4], messageTransportType())
		binary.LittleEndian.PutUint32(header[4:8], elem.keypair.remoteIndex)
		binary.LittleEndian.PutUint64(header[8:16], elem.nonce)

		paddingSize := calculatePaddingSize(len(elem.packet), int(device.tun.mtu.Load()))
		elem.packet = append(elem.packet, paddingZeros[:paddingSize]...)

		binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
		elem.packet = elem.keypair.send.Seal(header, nonce[:], elem.packet, nil)
		elem.packet = elem.buffer[:MessageEncapsulatingTransportSize+len(elem.packet)]
	}
}

// rsDecryptBatch decrypts an entire WireGuard inbound batch in one FFI call when all
// elements use Rust-backed AEAD keys, falling back transparently otherwise.
func (device *Device) rsDecryptBatch(elems []*QueueInboundElement) {
	n := len(elems)
	if n == 0 {
		return
	}

	var stackItems [128]C.HiddifyWgDecryptItem
	var items []C.HiddifyWgDecryptItem
	if n <= len(stackItems) {
		items = stackItems[:n]
	} else {
		items = make([]C.HiddifyWgDecryptItem, n)
	}

	var pinner runtime.Pinner
	defer pinner.Unpin()

	allRust := true
	for i, elem := range elems {
		rsAead, ok := elem.keypair.receive.(*rsWgAEAD)
		if !ok || rsAead == nil || rsAead.core == nil {
			allRust = false
			break
		}
		var pktPtr *C.uint8_t
		if len(elem.packet) > 0 {
			pinner.Pin(&elem.packet[0])
			pktPtr = (*C.uint8_t)(unsafe.Pointer(&elem.packet[0]))
		}
		items[i] = C.HiddifyWgDecryptItem{
			aead_handle: rsAead.core.h,
			pkt_ptr:     pktPtr,
			pkt_len:     C.size_t(len(elem.packet)),
		}
	}

	if allRust {
		C.hiddify_wg_batch_decrypt(&items[0], C.size_t(n))
		for i, elem := range elems {
			elem.counter = uint64(items[i].out_counter)
			outLen := int(items[i].out_len)
			if outLen < 0 {
				elem.packet = nil
			} else {
				content := elem.packet[MessageTransportOffsetContent:]
				elem.packet = content[:outLen]
			}
			runtime.KeepAlive(elem.keypair)
		}
		return
	}

	// Fallback for non-Rust mock AEAD implementations.
	var nonce [chacha20poly1305.NonceSize]byte
	for _, elem := range elems {
		counter := elem.packet[MessageTransportOffsetCounter:MessageTransportOffsetContent]
		content := elem.packet[MessageTransportOffsetContent:]
		elem.counter = binary.LittleEndian.Uint64(counter)
		binary.LittleEndian.PutUint64(nonce[0x4:0xc], elem.counter)
		var err error
		elem.packet, err = elem.keypair.receive.Open(content[:0], nonce[:], content, nil)
		if err != nil {
			elem.packet = nil
		}
	}
}
