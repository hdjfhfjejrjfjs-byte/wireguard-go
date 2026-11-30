package ratelimiter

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
	"net/netip"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

const (
	packetsPerSecond   = 20
	packetsBurstable   = 5
	garbageCollectTime = time.Second
	packetCost         = 1000000000 / packetsPerSecond
	maxTokens          = packetCost * packetsBurstable
)

type RatelimiterEntry struct {
	mu       sync.Mutex
	lastTime time.Time
	tokens   int64
}

type rsRatelimiterCore struct {
	h C.uintptr_t
}

func freeRatelimiterCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_ratelimiter_free(h)
	}
}

type Ratelimiter struct {
	mu      sync.RWMutex
	timeNow func() time.Time

	stopReset chan struct{} // send to reset, close to stop
	core      *rsRatelimiterCore
}

func (rate *Ratelimiter) ensureCoreLocked() *rsRatelimiterCore {
	if rate.core == nil {
		h := C.hiddify_wg_ratelimiter_new()
		c := &rsRatelimiterCore{h: h}
		runtime.AddCleanup(c, freeRatelimiterCore, h)
		rate.core = c
	}
	return rate.core
}

func (rate *Ratelimiter) Close() {
	rate.mu.Lock()
	defer rate.mu.Unlock()

	if rate.stopReset != nil {
		close(rate.stopReset)
		rate.stopReset = nil
	}
}

func (rate *Ratelimiter) Init() {
	rate.mu.Lock()
	defer rate.mu.Unlock()

	if rate.timeNow == nil {
		rate.timeNow = time.Now
	}

	if rate.stopReset != nil {
		close(rate.stopReset)
	}

	rate.stopReset = make(chan struct{})
	core := rate.ensureCoreLocked()
	C.hiddify_wg_ratelimiter_reset(core.h)
	runtime.KeepAlive(core)

	stopReset := rate.stopReset

	go func() {
		ticker := time.NewTicker(time.Second)
		ticker.Stop()
		for {
			select {
			case _, ok := <-stopReset:
				ticker.Stop()
				if !ok {
					return
				}
				ticker = time.NewTicker(time.Second)
			case <-ticker.C:
				if rate.cleanup() {
					ticker.Stop()
				}
			}
		}
	}()
}

func (rate *Ratelimiter) cleanup() (empty bool) {
	rate.mu.RLock()
	core := rate.core
	nowFn := rate.timeNow
	rate.mu.RUnlock()
	if core == nil {
		return true
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	res := C.hiddify_wg_ratelimiter_cleanup(core.h, C.int64_t(nowFn().UnixNano()))
	runtime.KeepAlive(core)
	return res != 0
}

func (rate *Ratelimiter) Allow(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	rate.mu.RLock()
	core := rate.core
	nowFn := rate.timeNow
	stopReset := rate.stopReset
	rate.mu.RUnlock()
	if core == nil {
		rate.mu.Lock()
		core = rate.ensureCoreLocked()
		if rate.timeNow == nil {
			rate.timeNow = time.Now
		}
		nowFn = rate.timeNow
		stopReset = rate.stopReset
		rate.mu.Unlock()
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	ipBytes := ip.AsSlice()
	var first C.uint8_t
	allowed := C.hiddify_wg_ratelimiter_allow(
		core.h,
		(*C.uint8_t)(unsafe.Pointer(&ipBytes[0])),
		C.size_t(len(ipBytes)),
		C.int64_t(nowFn().UnixNano()),
		&first,
	)
	runtime.KeepAlive(core)

	if first != 0 && stopReset != nil {
		rate.mu.RLock()
		if rate.stopReset == stopReset {
			select {
			case stopReset <- struct{}{}:
			default:
			}
		}
		rate.mu.RUnlock()
	}
	return allowed != 0
}
