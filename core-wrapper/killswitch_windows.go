//go:build windows

// Windows kill switch: our own WFP filters that block everything outside the tunnel.
// They belong to the app, not to the core, so they stay while the core restarts (server switch,
// automatic restart): no direct traffic in between.
// Soft mode: a dynamic WFP session; Windows deletes the filters when the process ends.
// Strict mode: persistent filters of our provider; they survive a crash and a reboot until
// KillSwitchOff (the app's Reset).
// Allowed while engaged: loopback, this process (the core's own connections) and the ping worker
// anika-ping.exe next to the DLL, sockets bound to
// the tunnel's addresses, the local network, DHCP, IPv6 neighbor discovery, DNS port 53 (server
// names must resolve while the tunnel is down; with the tunnel up the
// core's own leak filters block it outside the tunnel: a block in any sublayer wins).
package anikacore

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ksDLL            = windows.NewLazySystemDLL("fwpuclnt.dll")
	ksEngineOpen     = ksDLL.NewProc("FwpmEngineOpen0")
	ksEngineClose    = ksDLL.NewProc("FwpmEngineClose0")
	ksTxnBegin       = ksDLL.NewProc("FwpmTransactionBegin0")
	ksTxnCommit      = ksDLL.NewProc("FwpmTransactionCommit0")
	ksTxnAbort       = ksDLL.NewProc("FwpmTransactionAbort0")
	ksProviderAdd    = ksDLL.NewProc("FwpmProviderAdd0")
	ksProviderGet    = ksDLL.NewProc("FwpmProviderGetByKey0")
	ksProviderDelete = ksDLL.NewProc("FwpmProviderDeleteByKey0")
	ksSublayerAdd    = ksDLL.NewProc("FwpmSubLayerAdd0")
	ksSublayerDelete = ksDLL.NewProc("FwpmSubLayerDeleteByKey0")
	ksFilterAdd      = ksDLL.NewProc("FwpmFilterAdd0")
	ksFilterDelete   = ksDLL.NewProc("FwpmFilterDeleteById0")
	ksEnumCreate     = ksDLL.NewProc("FwpmFilterCreateEnumHandle0")
	ksEnumNext       = ksDLL.NewProc("FwpmFilterEnum0")
	ksEnumDestroy    = ksDLL.NewProc("FwpmFilterDestroyEnumHandle0")
	ksAppID          = ksDLL.NewProc("FwpmGetAppIdFromFileName0")
	ksFree           = ksDLL.NewProc("FwpmFreeMemory0")
)

// Keys of the strict mode's objects.
var (
	ksProviderKey = windows.GUID{Data1: 0xb3f5c1a2, Data2: 0x7d4e, Data3: 0x4b6f, Data4: [8]byte{0x9c, 0x21, 0x5a, 0x8e, 0x0d, 0x3f, 0x7b, 0x14}}
	ksSublayerKey = windows.GUID{Data1: 0xb3f5c1a3, Data2: 0x7d4e, Data3: 0x4b6f, Data4: [8]byte{0x9c, 0x21, 0x5a, 0x8e, 0x0d, 0x3f, 0x7b, 0x14}}
)

const ksName = "AnikaVPN kill switch"

// Values of fwptypes.h / fwpmtypes.h / winerror.h.
const (
	ksSessionDynamic = 1
	ksPersistent     = 1 // the same bit for a provider, a sublayer and a filter

	ksUint8      = 1
	ksUint16     = 2
	ksUint32     = 3
	ksBlobType   = 12
	ksV4AddrMask = 0x100
	ksV6AddrMask = 0x101

	ksMatchEqual    = 0
	ksMatchFlagsAll = 6
	ksFlagLoopback  = 1

	ksBlock  = 0x1001
	ksPermit = 0x1002

	ksErrProviderNotFound = 0x80320005
	ksErrSublayerNotFound = 0x80320007
	ksErrAlreadyExists    = 0x80320009
)

// Layer and condition keys of fwpmu.h.
var (
	ksLayerConnect4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	ksLayerConnect6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	ksLayerAccept4  = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	ksLayerAccept6  = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	ksCondFlags      = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	ksCondLocalAddr  = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	ksCondRemoteAddr = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	ksCondLocalPort  = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}} // ICMP: the type
	ksCondRemotePort = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	ksCondProtocol   = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	ksCondAppID      = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
)

// The local network stays reachable: private, link-local, multicast, broadcast.
var ksLAN = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Windows structures (x64 layouts).
type ksBlob struct {
	size uint32
	data *byte
}

type ksValue struct {
	typ   uint32
	value uintptr
}

type ksDisplay struct {
	name, description *uint16
}

type ksSession struct {
	key        windows.GUID
	display    ksDisplay
	flags      uint32
	txnWait    uint32
	processID  uint32
	sid        *windows.SID
	username   *uint16
	kernelMode int32
}

type ksProvider struct {
	key         windows.GUID
	display     ksDisplay
	flags       uint32
	data        ksBlob
	serviceName *uint16
}

type ksSublayer struct {
	key          windows.GUID
	display      ksDisplay
	flags        uint32
	providerKey  *windows.GUID
	providerData ksBlob
	weight       uint16
}

type ksCondition struct {
	field windows.GUID
	match uint32
	value ksValue
}

type ksFilter struct {
	key             windows.GUID
	display         ksDisplay
	flags           uint32
	providerKey     *windows.GUID
	providerData    ksBlob
	layer           windows.GUID
	sublayer        windows.GUID
	weight          ksValue
	numConditions   uint32
	conditions      *ksCondition
	actionType      uint32
	actionFilter    windows.GUID
	_               uint32
	contextKey      windows.GUID
	reserved        *windows.GUID
	id              uint64
	effectiveWeight ksValue
}

type ksV4 struct{ addr, mask uint32 }

type ksV6 struct {
	addr   [16]byte
	prefix uint8
}

var (
	ksMu      sync.Mutex
	ksDynamic windows.Handle // engine of the soft mode's session; 0 = not engaged
)

func ksCall(p *windows.LazyProc, args ...uintptr) uint32 {
	r, _, _ := p.Call(args...)
	return uint32(r)
}

func ksErr(what string, code uint32) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("kill switch: %s failed 0x%x", what, code)
}

func ksUTF16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func ksOpen(dynamic bool) (windows.Handle, error) {
	if err := ksDLL.Load(); err != nil {
		return 0, err
	}
	session := ksSession{display: ksDisplay{name: ksUTF16(ksName)}}
	if dynamic {
		session.flags = ksSessionDynamic
	}
	var engine windows.Handle
	code := ksCall(ksEngineOpen, 0, 10 /* RPC_C_AUTHN_WINNT */, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine)))
	return engine, ksErr("FwpmEngineOpen0", code)
}

// ksInTxn runs work in one transaction: the filters appear (or go) all at once.
func ksInTxn(engine windows.Handle, work func() error) error {
	if err := ksErr("FwpmTransactionBegin0", ksCall(ksTxnBegin, uintptr(engine), 0)); err != nil {
		return err
	}
	if err := work(); err != nil {
		ksTxnAbort.Call(uintptr(engine))
		return err
	}
	return ksErr("FwpmTransactionCommit0", ksCall(ksTxnCommit, uintptr(engine)))
}

func ksParse(cidrs ...string) ([]netip.Prefix, error) {
	var list []netip.Prefix
	for _, c := range cidrs {
		if c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		list = append(list, p.Masked())
	}
	return list, nil
}

// KillSwitchOn engages the kill switch (again = refresh). tun4 / tun6: the tunnel's own
// subnets ("198.18.0.1/30"; "" = none). Changing the mode adds the new filters first, then
// removes the old ones: no gap.
func KillSwitchOn(persistent bool, tun4, tun6 string) error {
	ksMu.Lock()
	defer ksMu.Unlock()
	tun, err := ksParse(tun4, tun6)
	if err != nil {
		return err
	}
	if persistent {
		if err := ksPersist(tun); err != nil {
			return err
		}
		ksCloseDynamic()
		return nil
	}
	if ksDynamic == 0 {
		engine, err := ksOpen(true)
		if err != nil {
			return err
		}
		err = ksInTxn(engine, func() error {
			sub := ksSublayer{display: ksDisplay{name: ksUTF16(ksName)}, weight: 0xfff0}
			var err error
			if sub.key, err = windows.GenerateGUID(); err != nil {
				return err
			}
			if err := ksErr("FwpmSubLayerAdd0", ksCall(ksSublayerAdd, uintptr(engine), uintptr(unsafe.Pointer(&sub)), 0)); err != nil {
				return err
			}
			return ksAddFilters(engine, &sub.key, nil, 0, tun)
		})
		if err != nil {
			ksEngineClose.Call(uintptr(engine))
			return err
		}
		ksDynamic = engine
	}
	return ksRemovePersistent()
}

// KillSwitchOff removes the kill switch of both modes. Nothing there = no error.
func KillSwitchOff() error {
	ksMu.Lock()
	defer ksMu.Unlock()
	ksCloseDynamic()
	return ksRemovePersistent()
}

// KillSwitchState: bit 0 = soft filters of this process are on, bit 1 = strict filters are in
// Windows (ours or left by a crashed run); -1 = Windows did not say.
func KillSwitchState() int {
	ksMu.Lock()
	defer ksMu.Unlock()
	state := 0
	if ksDynamic != 0 {
		state = 1
	}
	engine, err := ksOpen(false)
	if err != nil {
		return -1
	}
	defer ksEngineClose.Call(uintptr(engine))
	var provider unsafe.Pointer
	switch ksCall(ksProviderGet, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey)), uintptr(unsafe.Pointer(&provider))) {
	case 0:
		ksFree.Call(uintptr(unsafe.Pointer(&provider)))
		return state | 2
	case ksErrProviderNotFound:
		return state
	}
	return -1
}

func ksCloseDynamic() {
	if ksDynamic != 0 {
		ksEngineClose.Call(uintptr(ksDynamic))
		ksDynamic = 0
	}
}

func ksPersist(tun []netip.Prefix) error {
	engine, err := ksOpen(false)
	if err != nil {
		return err
	}
	defer ksEngineClose.Call(uintptr(engine))
	return ksInTxn(engine, func() error {
		provider := ksProvider{key: ksProviderKey, display: ksDisplay{name: ksUTF16(ksName)}, flags: ksPersistent}
		if code := ksCall(ksProviderAdd, uintptr(engine), uintptr(unsafe.Pointer(&provider)), 0); code != 0 && code != ksErrAlreadyExists {
			return ksErr("FwpmProviderAdd0", code)
		}
		// filters of an earlier run go: the app's path or the list may have changed
		if err := ksDeleteFilters(engine); err != nil {
			return err
		}
		sub := ksSublayer{
			key: ksSublayerKey, display: ksDisplay{name: ksUTF16(ksName)}, flags: ksPersistent,
			providerKey: &ksProviderKey, weight: 0xfff0,
		}
		if code := ksCall(ksSublayerAdd, uintptr(engine), uintptr(unsafe.Pointer(&sub)), 0); code != 0 && code != ksErrAlreadyExists {
			return ksErr("FwpmSubLayerAdd0", code)
		}
		return ksAddFilters(engine, &ksSublayerKey, &ksProviderKey, ksPersistent, tun)
	})
}

func ksRemovePersistent() error {
	engine, err := ksOpen(false)
	if err != nil {
		return err
	}
	defer ksEngineClose.Call(uintptr(engine))
	var provider unsafe.Pointer
	switch code := ksCall(ksProviderGet, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey)), uintptr(unsafe.Pointer(&provider))); code {
	case 0:
		ksFree.Call(uintptr(unsafe.Pointer(&provider)))
	case ksErrProviderNotFound:
		return nil // nothing of ours (also the answer for a user without administrator rights)
	default:
		return ksErr("FwpmProviderGetByKey0", code)
	}
	return ksInTxn(engine, func() error {
		if err := ksDeleteFilters(engine); err != nil {
			return err
		}
		if code := ksCall(ksSublayerDelete, uintptr(engine), uintptr(unsafe.Pointer(&ksSublayerKey))); code != 0 && code != ksErrSublayerNotFound {
			return ksErr("FwpmSubLayerDeleteByKey0", code)
		}
		if code := ksCall(ksProviderDelete, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey))); code != 0 && code != ksErrProviderNotFound {
			return ksErr("FwpmProviderDeleteByKey0", code)
		}
		return nil
	})
}

// ksDeleteFilters deletes every filter of our provider.
func ksDeleteFilters(engine windows.Handle) error {
	var enum windows.Handle
	if err := ksErr("FwpmFilterCreateEnumHandle0", ksCall(ksEnumCreate, uintptr(engine), 0, uintptr(unsafe.Pointer(&enum)))); err != nil {
		return err
	}
	var ids []uint64
	for {
		var entries unsafe.Pointer
		var count uint32
		if code := ksCall(ksEnumNext, uintptr(engine), uintptr(enum), 256, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count))); code != 0 {
			ksEnumDestroy.Call(uintptr(engine), uintptr(enum))
			return ksErr("FwpmFilterEnum0", code)
		}
		if count > 0 {
			for _, f := range unsafe.Slice((**ksFilter)(entries), count) {
				if f.providerKey != nil && *f.providerKey == ksProviderKey {
					ids = append(ids, f.id)
				}
			}
		}
		if entries != nil {
			ksFree.Call(uintptr(unsafe.Pointer(&entries)))
		}
		if count == 0 {
			break
		}
	}
	ksEnumDestroy.Call(uintptr(engine), uintptr(enum))
	for _, id := range ids {
		if err := ksErr("FwpmFilterDeleteById0", ksCall(ksFilterDelete, uintptr(engine), uintptr(id))); err != nil {
			return err
		}
	}
	return nil
}

type rule struct {
	name       string
	conditions []ksCondition
}

// pingWorkerPath is anika-ping.exe next to this DLL (the app's resources folder), "" when it is not there.
func pingWorkerPath() string {
	var h windows.Handle
	err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(*uint16)(unsafe.Pointer(&ksProviderKey)), &h)
	if err != nil {
		return ""
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetModuleFileName(h, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return ""
	}
	path := filepath.Join(filepath.Dir(windows.UTF16ToString(buf[:n])), "anika-ping.exe")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

func ksEqual(field *windows.GUID, typ uint32, value uintptr) ksCondition {
	return ksCondition{field: *field, match: ksMatchEqual, value: ksValue{typ: typ, value: value}}
}

// ksAddFilters adds the filter set to a sublayer: per layer "block everything" (weight 0) under
// the permits (weight 1). Conditions on the same field match when any of them does.
func ksAddFilters(engine windows.Handle, sublayer, provider *windows.GUID, flags uint32, tun []netip.Prefix) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// the app itself and its ping worker (pings go outside the tunnel, bound to the physical adapter)
	apps := []string{exe}
	if w := pingWorkerPath(); w != "" {
		apps = append(apps, w)
	}
	var self rule
	self.name = "the app"
	for _, path := range apps {
		var appID *ksBlob
		if err := ksErr("FwpmGetAppIdFromFileName0", ksCall(ksAppID, uintptr(unsafe.Pointer(ksUTF16(path))), uintptr(unsafe.Pointer(&appID)))); err != nil {
			return err
		}
		defer ksFree.Call(uintptr(unsafe.Pointer(&appID)))
		self.conditions = append(self.conditions, ksEqual(&ksCondAppID, ksBlobType, uintptr(unsafe.Pointer(appID))))
	}

	// conditions hold these only as numbers: keep them alive until the last call
	var keep []any
	defer runtime.KeepAlive(&keep)
	addr := func(field *windows.GUID, prefixes []netip.Prefix, ipv6 bool) []ksCondition {
		var list []ksCondition
		for _, p := range prefixes {
			if p.Addr().Is6() != ipv6 {
				continue
			}
			if ipv6 {
				v := &ksV6{addr: p.Addr().As16(), prefix: uint8(p.Bits())}
				keep = append(keep, v)
				list = append(list, ksEqual(field, ksV6AddrMask, uintptr(unsafe.Pointer(v))))
			} else {
				a := p.Addr().As4()
				v := &ksV4{addr: binary.BigEndian.Uint32(a[:]), mask: ^uint32(0) << (32 - p.Bits())}
				keep = append(keep, v)
				list = append(list, ksEqual(field, ksV4AddrMask, uintptr(unsafe.Pointer(v))))
			}
		}
		return list
	}

	loopback := rule{"loopback", []ksCondition{{field: ksCondFlags, match: ksMatchFlagsAll, value: ksValue{typ: ksUint32, value: ksFlagLoopback}}}}
	// server names must resolve while the tunnel is down
	dns := rule{"DNS", []ksCondition{
		ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_TCP), ksEqual(&ksCondRemotePort, ksUint16, 53),
	}}
	dhcp := rule{"DHCP", []ksCondition{
		ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondLocalPort, ksUint16, 68), ksEqual(&ksCondRemotePort, ksUint16, 67),
	}}
	dhcp6 := rule{"DHCPv6", []ksCondition{
		ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondLocalPort, ksUint16, 546), ksEqual(&ksCondRemotePort, ksUint16, 547),
	}}
	// ICMPv6 neighbor and multicast listener discovery (the type sits in the local port field)
	discovery := rule{"IPv6 neighbor discovery", []ksCondition{ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_ICMPV6)}}
	for _, t := range []uintptr{130, 131, 132, 133, 134, 135, 136, 137, 143} {
		discovery.conditions = append(discovery.conditions, ksEqual(&ksCondLocalPort, ksUint16, t))
	}

	for _, layer := range []struct {
		key     *windows.GUID
		ipv6    bool
		connect bool
	}{
		{&ksLayerConnect4, false, true}, {&ksLayerAccept4, false, false},
		{&ksLayerConnect6, true, true}, {&ksLayerAccept6, true, false},
	} {
		rules := []rule{loopback, self, {"the local network", addr(&ksCondRemoteAddr, ksLAN, layer.ipv6)}}
		if through := addr(&ksCondLocalAddr, tun, layer.ipv6); len(through) > 0 {
			rules = append(rules, rule{"through the tunnel", through})
		}
		if layer.ipv6 {
			rules = append(rules, dhcp6, discovery)
		} else {
			rules = append(rules, dhcp)
		}
		if layer.connect {
			rules = append(rules, dns)
		}
		for _, r := range rules {
			if err := ksAdd(engine, sublayer, provider, layer.key, "permit "+r.name, flags, ksPermit, 1, r.conditions); err != nil {
				return err
			}
		}
		if err := ksAdd(engine, sublayer, provider, layer.key, "block the rest", flags, ksBlock, 0, nil); err != nil {
			return err
		}
	}
	return nil
}

func ksAdd(engine windows.Handle, sublayer, provider, layer *windows.GUID, name string, flags, action uint32, weight uint8, conditions []ksCondition) error {
	filter := ksFilter{
		display:       ksDisplay{name: ksUTF16(ksName + ": " + name)},
		flags:         flags,
		providerKey:   provider,
		layer:         *layer,
		sublayer:      *sublayer,
		weight:        ksValue{typ: ksUint8, value: uintptr(weight)},
		numConditions: uint32(len(conditions)),
		actionType:    action,
	}
	if len(conditions) > 0 {
		filter.conditions = &conditions[0]
	}
	return ksErr("FwpmFilterAdd0 ("+name+")", ksCall(ksFilterAdd, uintptr(engine), uintptr(unsafe.Pointer(&filter)), 0, 0))
}
