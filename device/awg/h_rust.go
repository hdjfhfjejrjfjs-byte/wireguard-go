package awg

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"github.com/tevino/abool"
	"go.uber.org/atomic"
)

func rsTakeBytes(buf C.HiddifyBuf) []byte {
	if buf.ptr == nil || buf.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(buf)
	return C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
}

func rsTakeError(buf C.HiddifyBuf, fallback string) error {
	b := rsTakeBytes(buf)
	if len(b) == 0 {
		return errors.New(fallback)
	}
	return errors.New(string(b))
}

func rsStrPtr(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

type IpcFields struct{ Key, Value string }

type EnumTag string

const (
	BytesEnumTag        EnumTag = "b"
	CounterEnumTag      EnumTag = "c"
	TimestampEnumTag    EnumTag = "t"
	RandomBytesEnumTag  EnumTag = "r"
	WaitTimeoutEnumTag  EnumTag = "wt"
	WaitResponseEnumTag EnumTag = "wr"
)

type aSecCfgType struct {
	IsSet                      bool
	JunkPacketCount            int
	JunkPacketMinSize          int
	JunkPacketMaxSize          int
	InitHeaderJunkSize         int
	ResponseHeaderJunkSize     int
	CookieReplyHeaderJunkSize  int
	TransportHeaderJunkSize    int
	InitPacketMagicHeader      uint32
	ResponsePacketMagicHeader  uint32
	UnderloadPacketMagicHeader uint32
	TransportPacketMagicHeader uint32
}

type Limit struct {
	Min        uint32
	Max        uint32
	HeaderType uint32
}

func NewLimit(min, max, headerType uint32) (Limit, error) {
	if min > max {
		return Limit{}, fmt.Errorf("min (%d) cannot be greater than max (%d)", min, max)
	}
	return Limit{Min: min, Max: max, HeaderType: headerType}, nil
}

func ParseMagicHeader(key, value string, defaultHeaderType uint32) (Limit, error) {
	vp, vl := rsStrPtr(value)
	var minV, maxV C.uint32_t
	var oErr C.HiddifyBuf
	if C.hiddify_wg_awg_parse_magic(vp, vl, &minV, &maxV, &oErr) != 0 {
		return Limit{}, fmt.Errorf("key %s: %w", key, rsTakeError(oErr, "invalid magic header"))
	}
	return Limit{Min: uint32(minV), Max: uint32(maxV), HeaderType: defaultHeaderType}, nil
}

type Limits []Limit

func NewLimits(limits []Limit) Limits {
	slices.SortFunc(limits, func(a, b Limit) int {
		if a.Min < b.Min {
			return -1
		} else if a.Min > b.Min {
			return 1
		}
		return 0
	})
	return Limits(limits)
}

type Protocol struct {
	IsASecOn         abool.AtomicBool
	ASecMux          sync.RWMutex
	ASecCfg          aSecCfgType
	JunkCreator      junkCreator
	HandshakeHandler SpecialHandshakeHandler
}

func (protocol *Protocol) CreateInitHeaderJunk() ([]byte, error) {
	return protocol.createHeaderJunk(protocol.ASecCfg.InitHeaderJunkSize)
}

func (protocol *Protocol) CreateResponseHeaderJunk() ([]byte, error) {
	return protocol.createHeaderJunk(protocol.ASecCfg.ResponseHeaderJunkSize)
}

func (protocol *Protocol) CreateCookieReplyHeaderJunk() ([]byte, error) {
	return protocol.createHeaderJunk(protocol.ASecCfg.CookieReplyHeaderJunkSize)
}

func (protocol *Protocol) CreateTransportHeaderJunk(packetSize int) ([]byte, error) {
	return protocol.createHeaderJunk(protocol.ASecCfg.TransportHeaderJunkSize, packetSize)
}

func (protocol *Protocol) createHeaderJunk(junkSize int, optExtraSize ...int) ([]byte, error) {
	extraSize := 0
	if len(optExtraSize) == 1 {
		extraSize = optExtraSize[0]
	}
	var junk []byte
	protocol.ASecMux.RLock()
	if junkSize != 0 {
		buf := make([]byte, 0, junkSize+extraSize)
		writer := bytes.NewBuffer(buf[:0])
		err := protocol.JunkCreator.AppendJunk(writer, junkSize)
		if err != nil {
			protocol.ASecMux.RUnlock()
			return nil, err
		}
		junk = writer.Bytes()
	}
	protocol.ASecMux.RUnlock()
	return junk, nil
}

type junkCreator struct {
	aSecCfg aSecCfgType
}

func NewJunkCreator(aSecCfg aSecCfgType) (junkCreator, error) {
	return junkCreator{aSecCfg: aSecCfg}, nil
}

func (jc *junkCreator) CreateJunkPackets(junks *[][]byte) error {
	if jc.aSecCfg.JunkPacketCount == 0 {
		return nil
	}
	var outPacked C.HiddifyBuf
	C.hiddify_wg_awg_random_junk(
		C.size_t(jc.aSecCfg.JunkPacketCount),
		C.size_t(jc.aSecCfg.JunkPacketMinSize),
		C.size_t(jc.aSecCfg.JunkPacketMaxSize),
		&outPacked,
	)
	packed := rsTakeBytes(outPacked)
	off := 0
	for off+4 <= len(packed) {
		n := int(binary.LittleEndian.Uint32(packed[off : off+4]))
		off += 4
		if off+n > len(packed) {
			break
		}
		*junks = append(*junks, append([]byte{}, packed[off:off+n]...))
		off += n
	}
	return nil
}

func (jc *junkCreator) randomPacketSize() int {
	span := jc.aSecCfg.JunkPacketMaxSize - jc.aSecCfg.JunkPacketMinSize
	if span <= 0 {
		return jc.aSecCfg.JunkPacketMinSize
	}
	b, _ := jc.randomJunkWithSize(8)
	return int(binary.LittleEndian.Uint64(b)%uint64(span)) + jc.aSecCfg.JunkPacketMinSize
}

func (jc *junkCreator) AppendJunk(writer *bytes.Buffer, size int) error {
	headerJunk, err := jc.randomJunkWithSize(size)
	if err != nil {
		return fmt.Errorf("create header junk: %v", err)
	}
	_, err = writer.Write(headerJunk)
	if err != nil {
		return fmt.Errorf("write header junk: %v", err)
	}
	return nil
}

func (jc *junkCreator) randomJunkWithSize(size int) ([]byte, error) {
	var out C.HiddifyBuf
	C.hiddify_wg_awg_random_bytes(C.size_t(size), &out)
	b := rsTakeBytes(out)
	if b == nil {
		return make([]byte, size), nil
	}
	return b, nil
}

type Generator interface {
	Generate() []byte
	Size() int
}

type rsTagHandle struct {
	h C.uintptr_t
}

func freeTagHandle(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_wg_awg_tag_free(h)
	}
}

type rsSingleTagGen struct {
	core *rsTagHandle
	size int
}

func newRsSingleTagGen(tagExpr string) (*rsSingleTagGen, error) {
	sp, sl := rsStrPtr(tagExpr)
	var h C.uintptr_t
	var sz C.size_t
	var oErr C.HiddifyBuf
	if C.hiddify_wg_awg_tag_parse(sp, sl, &h, &sz, &oErr) != 0 {
		return nil, rsTakeError(oErr, "invalid tag")
	}
	c := &rsTagHandle{h: h}
	runtime.AddCleanup(c, freeTagHandle, h)
	return &rsSingleTagGen{core: c, size: int(sz)}, nil
}

func (g *rsSingleTagGen) Generate() []byte {
	var waitMs C.uint32_t
	var out C.HiddifyBuf
	C.hiddify_wg_awg_tag_generate(
		g.core.h,
		C.uint64_t(PacketCounter.Load()),
		C.int64_t(time.Now().Unix()),
		&waitMs,
		&out,
	)
	runtime.KeepAlive(g.core)
	if waitMs > 0 {
		time.Sleep(time.Duration(waitMs) * time.Millisecond)
	}
	b := rsTakeBytes(out)
	if b == nil {
		return []byte{}
	}
	return b
}

func (g *rsSingleTagGen) Size() int { return g.size }

func newBytesGenerator(param string) (Generator, error) {
	return newRsSingleTagGen("<b " + param + ">")
}

func newRandomPacketGenerator(param string) (Generator, error) {
	return newRsSingleTagGen("<r " + param + ">")
}

func newTimestampGenerator(param string) (Generator, error) {
	if len(param) != 0 {
		return nil, fmt.Errorf("timestamp param needs to be empty: %s", param)
	}
	return newRsSingleTagGen("<t>")
}

func newWaitTimeoutGenerator(param string) (Generator, error) {
	return newRsSingleTagGen("<wt " + param + ">")
}

func newPacketCounterGenerator(param string) (Generator, error) {
	if len(param) != 0 {
		return nil, fmt.Errorf("packet counter param needs to be empty: %s", param)
	}
	return newRsSingleTagGen("<c>")
}

type TagJunkPacketGenerator struct {
	name       string
	tagValue   string
	packetSize int
	core       *rsTagHandle
	generators []Generator
}

func newTagJunkPacketGenerator(name, tagValue string, size int) TagJunkPacketGenerator {
	return TagJunkPacketGenerator{
		name:       name,
		tagValue:   tagValue,
		generators: make([]Generator, 0, size),
	}
}

func Parse(name, input string) (TagJunkPacketGenerator, error) {
	sp, sl := rsStrPtr(input)
	var h C.uintptr_t
	var sz C.size_t
	var oErr C.HiddifyBuf
	if C.hiddify_wg_awg_tag_parse(sp, sl, &h, &sz, &oErr) != 0 {
		return TagJunkPacketGenerator{}, rsTakeError(oErr, "parse awg tag failed")
	}
	c := &rsTagHandle{h: h}
	runtime.AddCleanup(c, freeTagHandle, h)
	return TagJunkPacketGenerator{
		name:       name,
		tagValue:   input,
		packetSize: int(sz),
		core:       c,
	}, nil
}

func (tg *TagJunkPacketGenerator) append(generator Generator) {
	tg.generators = append(tg.generators, generator)
	tg.packetSize += generator.Size()
}

func (tg *TagJunkPacketGenerator) generatePacket() []byte {
	if tg.core != nil && len(tg.generators) == 0 {
		var waitMs C.uint32_t
		var out C.HiddifyBuf
		C.hiddify_wg_awg_tag_generate(
			tg.core.h,
			C.uint64_t(PacketCounter.Load()),
			C.int64_t(time.Now().Unix()),
			&waitMs,
			&out,
		)
		runtime.KeepAlive(tg.core)
		if waitMs > 0 {
			time.Sleep(time.Duration(waitMs) * time.Millisecond)
		}
		b := rsTakeBytes(out)
		if b == nil {
			return []byte{}
		}
		return b
	}
	packet := make([]byte, 0, tg.packetSize)
	for _, generator := range tg.generators {
		packet = append(packet, generator.Generate()...)
	}
	return packet
}

func (tg *TagJunkPacketGenerator) Name() string {
	return tg.name
}

func (tg *TagJunkPacketGenerator) nameIndex() (int, error) {
	if len(tg.name) != 2 {
		return 0, fmt.Errorf("name must be 2 character long: %s", tg.name)
	}
	index, err := strconv.Atoi(tg.name[1:2])
	if err != nil {
		return 0, fmt.Errorf("name 2 char should be an int %w", err)
	}
	return index, nil
}

func (tg *TagJunkPacketGenerator) IpcGetFields() IpcFields {
	return IpcFields{Key: tg.name, Value: tg.tagValue}
}

type TagJunkPacketGenerators struct {
	tagGenerators    []TagJunkPacketGenerator
	length           int
	DefaultJunkCount int
}

func (generators *TagJunkPacketGenerators) AppendGenerator(generator TagJunkPacketGenerator) {
	generators.tagGenerators = append(generators.tagGenerators, generator)
	generators.length++
}

func (generators *TagJunkPacketGenerators) IsDefined() bool {
	return len(generators.tagGenerators) > 0
}

func (generators *TagJunkPacketGenerators) Validate() error {
	seen := make([]bool, len(generators.tagGenerators))
	for _, generator := range generators.tagGenerators {
		index, err := generator.nameIndex()
		if index > len(generators.tagGenerators) {
			return fmt.Errorf("junk packet index should be consecutive")
		}
		if err != nil {
			return fmt.Errorf("name index: %w", err)
		}
		seen[index-1] = true
	}
	for _, found := range seen {
		if !found {
			return fmt.Errorf("junk packet index should be consecutive")
		}
	}
	return nil
}

func (generators *TagJunkPacketGenerators) GeneratePackets() [][]byte {
	rv := make([][]byte, 0, generators.length+generators.DefaultJunkCount)
	for i, tagGenerator := range generators.tagGenerators {
		rv = append(rv, make([]byte, tagGenerator.packetSize))
		copy(rv[i], tagGenerator.generatePacket())
		PacketCounter.Inc()
	}
	PacketCounter.Add(uint64(generators.DefaultJunkCount))
	return rv
}

func (tg *TagJunkPacketGenerators) IpcGetFields() []IpcFields {
	rv := make([]IpcFields, 0, len(tg.tagGenerators))
	for _, generator := range tg.tagGenerators {
		rv = append(rv, generator.IpcGetFields())
	}
	return rv
}

var PacketCounter *atomic.Uint64 = atomic.NewUint64(0)

var WaitResponse = struct {
	Channel    chan struct{}
	ShouldWait *abool.AtomicBool
}{
	make(chan struct{}, 1),
	abool.New(),
}

type SpecialHandshakeHandler struct {
	isFirstDone    bool
	SpecialJunk    TagJunkPacketGenerators
	ControlledJunk TagJunkPacketGenerators
	nextItime      time.Time
	ITimeout       time.Duration
	IsSet          bool
}

func (handler *SpecialHandshakeHandler) Validate() error {
	var errs []error
	if err := handler.SpecialJunk.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := handler.ControlledJunk.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (handler *SpecialHandshakeHandler) GenerateSpecialJunk() [][]byte {
	if !handler.SpecialJunk.IsDefined() {
		return nil
	}
	if !handler.isFirstDone {
		handler.isFirstDone = true
	} else if !handler.isTimeToSendSpecial() {
		return nil
	}
	rv := handler.SpecialJunk.GeneratePackets()
	handler.nextItime = time.Now().Add(handler.ITimeout)
	return rv
}

func (handler *SpecialHandshakeHandler) isTimeToSendSpecial() bool {
	return time.Now().After(handler.nextItime)
}

func (handler *SpecialHandshakeHandler) GenerateControlledJunk() [][]byte {
	if !handler.ControlledJunk.IsDefined() {
		return nil
	}
	return handler.ControlledJunk.GeneratePackets()
}
