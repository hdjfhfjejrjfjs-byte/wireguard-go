package replay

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

import "runtime"

const (
	blockBitLog = 6
	blockBits   = 1 << blockBitLog
	ringBlocks  = 1 << 7
	windowSize  = (ringBlocks - 1) * blockBits
	blockMask   = ringBlocks - 1
	bitMask     = blockBits - 1
)

type rsReplayCore struct {
	h C.uintptr_t
}

func freeReplayCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_replay_free(h)
	}
}

type Filter struct {
	core *rsReplayCore
}

func (f *Filter) ensureCore() *rsReplayCore {
	if f.core == nil {
		h := C.hiddify_wg_replay_new()
		c := &rsReplayCore{h: h}
		runtime.AddCleanup(c, freeReplayCore, h)
		f.core = c
	}
	return f.core
}

func (f *Filter) Reset() {
	if f.core == nil {
		return
	}
	C.hiddify_wg_replay_reset(f.core.h)
	runtime.KeepAlive(f.core)
}

func (f *Filter) ValidateCounter(counter, limit uint64) bool {
	c := f.ensureCore()
	ok := C.hiddify_wg_replay_validate(c.h, C.uint64_t(counter), C.uint64_t(limit)) != 0
	runtime.KeepAlive(c)
	return ok
}
