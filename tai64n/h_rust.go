package tai64n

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
	"time"
	"unsafe"
)

const (
	TimestampSize = 12
	base          = uint64(0x400000000000000a)
	whitenerMask  = uint32(0x1000000 - 1)
)

type Timestamp [TimestampSize]byte

func stamp(t time.Time) Timestamp {
	var out Timestamp
	C.hiddify_wg_tai64n_stamp(
		C.int64_t(t.Unix()),
		C.uint32_t(t.Nanosecond()),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

func Now() Timestamp {
	return stamp(time.Now())
}

func (t1 Timestamp) After(t2 Timestamp) bool {
	return C.hiddify_wg_tai64n_after(
		(*C.uint8_t)(unsafe.Pointer(&t1[0])),
		(*C.uint8_t)(unsafe.Pointer(&t2[0])),
	) != 0
}

func (t Timestamp) String() string {
	return time.Unix(int64(binary.BigEndian.Uint64(t[:8])-base), int64(binary.BigEndian.Uint32(t[8:12]))).String()
}
