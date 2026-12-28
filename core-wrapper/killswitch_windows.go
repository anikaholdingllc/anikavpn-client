//go:build windows

// Windows kill switch: our own WFP filters that block everything outside the tunnel.
// They belong to the app, not to the core, so they stay while the core restarts (server switch,
// automatic restart): no direct traffic in between.
// Soft mode: a dynamic WFP session; Windows deletes the filters when the process ends.
// Strict mode: persistent filters of our provider; they survive a crash and a reboot until
// KillSwitchOff (the app's Reset). The provider's description holds the Windows account (SID) that
// turned strict mode on through the tunnel service ("" = unknown: the app itself, an older version).
// Allowed while engaged: loopback, this process (the core's own connections) and the ping worker
// anika-ping.exe next to the DLL, sockets bound to
// the tunnel's addresses, the local network, DHCP, IPv6 neighbor discovery, and DNS port 53 for the
// Windows name resolver service only (server names must resolve while the tunnel is down; with the
// tunnel up the core's own leak filters block it outside the tunnel: a block in any sublayer wins).
// No other program gets port 53, also not to the local network (the router's resolver would send the names
// outside the tunnel): an open port 53 would be a way around the tunnel.
// Forwarded traffic (WSL2 and Hyper-V virtual machines, Docker behind Windows NAT, a shared connection):
// it never meets the connect / accept layers, so the IP forward layers block it too. Allowed there: to the
// local network, and out through the tunnel adapter while it exists (its LUID; added when the core starts).
// Not covered: a virtual machine bridged to the physical adapter (external switch) and WSL2 mirrored mode;
// their packets do not pass the forward layers of this PC.
// WSL2 under the Windows 11 Hyper-V firewall does not pass them either: killswitch_hyperv_windows.go blocks it
// while strict filters are there and the tunnel is down.
package anikacore

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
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

	ksAliasToLuid = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceAliasToLuid")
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
	ksUint64     = 4 // the value points to the number
	ksBlobType   = 12
	ksSDType     = 14 // a security descriptor: matches when it gives the connection's user "match" access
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
	ksLayerForward4 = windows.GUID{Data1: 0xa82acc24, Data2: 0x4ee1, Data3: 0x4ee1, Data4: [8]byte{0xb4, 0x65, 0xfd, 0x1d, 0x25, 0xcb, 0x10, 0xa4}}
	ksLayerForward6 = windows.GUID{Data1: 0x7b964818, Data2: 0x19c7, Data3: 0x493a, Data4: [8]byte{0xb7, 0x1f, 0x83, 0x2c, 0x36, 0x84, 0xd2, 0x8c}}

	ksCondFlags      = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	ksCondLocalAddr  = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	ksCondRemoteAddr = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	ksCondLocalPort  = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}} // ICMP: the type
	ksCondRemotePort = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	ksCondProtocol   = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	ksCondAppID      = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	ksCondUser       = windows.GUID{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}}
	ksCondDestAddr   = windows.GUID{Data1: 0x2d79133b, Data2: 0xb390, Data3: 0x45c6, Data4: [8]byte{0x86, 0x99, 0xac, 0xac, 0xea, 0xaf, 0xed, 0x33}} // forward layers
	ksCondForwardIf  = windows.GUID{Data1: 0x1076b8a5, Data2: 0x6323, Data3: 0x4c5e, Data4: [8]byte{0x98, 0x10, 0xe8, 0xd3, 0xfc, 0x9e, 0x61, 0x36}} // LUID the packet leaves on
)

// ksResolver is the Windows service that sends the DNS questions of every program that asks Windows for a
// name (the app's core and its Java part do). It is the only one the filters give port 53.
const ksResolver = "Dnscache"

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
	ksMu         sync.Mutex
	ksDynamic    windows.Handle // engine of the soft mode's session; 0 = not engaged
	ksDynamicSub windows.GUID   // its sublayer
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
	return ksOn(persistent, "", tun4, tun6)
}

// ksOn: KillSwitchOn; owner = the account that asks (kept with strict filters, "" = unknown).
func ksOn(persistent bool, owner, tun4, tun6 string) error {
	err := ksSwitchOn(persistent, owner, tun4, tun6)
	hvSync() // also after an error: the filters may have changed
	return err
}

func ksSwitchOn(persistent bool, owner, tun4, tun6 string) error {
	ksMu.Lock()
	defer ksMu.Unlock()
	tun, err := ksParse(tun4, tun6)
	if err != nil {
		return err
	}
	if persistent {
		if err := ksPersist(tun, owner); err != nil {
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
			ksDynamicSub = sub.key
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
	ksCloseDynamic()
	err := ksRemovePersistent()
	ksMu.Unlock()
	hvSync() // the user's Hyper-V firewall values come back (killswitch_hyperv_windows.go)
	return err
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

// ksStrictOwner: are strict filters in Windows, and which account turned them on ("" = unknown).
func ksStrictOwner() (bool, string, error) {
	ksMu.Lock()
	defer ksMu.Unlock()
	engine, err := ksOpen(false)
	if err != nil {
		return false, "", err
	}
	defer ksEngineClose.Call(uintptr(engine))
	var provider unsafe.Pointer
	switch code := ksCall(ksProviderGet, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey)), uintptr(unsafe.Pointer(&provider))); code {
	case 0:
	case ksErrProviderNotFound:
		return false, "", nil
	default:
		return false, "", ksErr("FwpmProviderGetByKey0", code)
	}
	defer ksFree.Call(uintptr(unsafe.Pointer(&provider)))
	owner := ""
	if d := (*ksProvider)(provider).display.description; d != nil {
		owner = ksOwnerSID(windows.UTF16PtrToString(d))
	}
	return true, owner, nil
}

// ksOwnerSID: the description is used only when it is a valid account SID.
func ksOwnerSID(s string) string {
	if s == "" {
		return ""
	}
	sid, err := windows.StringToSid(s)
	if err != nil || !sid.IsValid() {
		return ""
	}
	return sid.String()
}

// KillSwitchSoftOff removes the soft mode's filters only; strict ones stay.
func KillSwitchSoftOff() {
	ksMu.Lock()
	defer ksMu.Unlock()
	ksCloseDynamic()
}

// ksExtraApps: more program files the filters let through (the tunnel service names the app here).
var ksExtraApps []string

func ksCloseDynamic() {
	if ksDynamic != 0 {
		ksEngineClose.Call(uintptr(ksDynamic))
		ksDynamic = 0
	}
}

func ksPersist(tun []netip.Prefix, owner string) error {
	engine, err := ksOpen(false)
	if err != nil {
		return err
	}
	defer ksEngineClose.Call(uintptr(engine))
	return ksInTxn(engine, func() error {
		// objects of an earlier run go (the app's path, the list or the owner may have changed); one
		// transaction, so the old filters stay until the new ones are in
		if err := ksDeleteFilters(engine); err != nil {
			return err
		}
		if code := ksCall(ksSublayerDelete, uintptr(engine), uintptr(unsafe.Pointer(&ksSublayerKey))); code != 0 && code != ksErrSublayerNotFound {
			return ksErr("FwpmSubLayerDeleteByKey0", code)
		}
		if code := ksCall(ksProviderDelete, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey))); code != 0 && code != ksErrProviderNotFound {
			return ksErr("FwpmProviderDeleteByKey0", code)
		}
		provider := ksProvider{key: ksProviderKey, display: ksDisplay{name: ksUTF16(ksName)}, flags: ksPersistent}
		if owner = ksOwnerSID(owner); owner != "" {
			provider.display.description = ksUTF16(owner)
		}
		if err := ksErr("FwpmProviderAdd0", ksCall(ksProviderAdd, uintptr(engine), uintptr(unsafe.Pointer(&provider)), 0)); err != nil {
			return err
		}
		sub := ksSublayer{
			key: ksSublayerKey, display: ksDisplay{name: ksUTF16(ksName)}, flags: ksPersistent,
			providerKey: &ksProviderKey, weight: 0xfff0,
		}
		if err := ksErr("FwpmSubLayerAdd0", ksCall(ksSublayerAdd, uintptr(engine), uintptr(unsafe.Pointer(&sub)), 0)); err != nil {
			return err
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
	return ksDeleteWhere(engine, func(f *ksFilter) bool { return f.providerKey != nil && *f.providerKey == ksProviderKey })
}

// ksDeleteWhere deletes every filter that mine says is ours.
func ksDeleteWhere(engine windows.Handle, mine func(*ksFilter) bool) error {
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
				if mine(f) {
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

// Weights inside our sublayer: the matching filter with the highest weight decides.
const (
	ksWeightBlockAll = 0 // "block the rest"
	ksWeightPermit   = 1 // the local network, DHCP, IPv6 neighbor discovery
	ksWeightBlockDNS = 2 // port 53 to the local network: above the local network's permit
	ksWeightAlways   = 3 // loopback, the app, the tunnel, the Windows resolver: above that block
)

type rule struct {
	name       string
	conditions []ksCondition
	block      bool  // false = permit
	weight     uint8 // ksWeight...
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

// ksServiceSID is the identity Windows gives a service of that name: "S-1-5-80-" and the SHA-1 of the
// upper-case UTF-16 name as five numbers (Windows defines it so; the hash is a name here, not a protection).
// The same on every PC, no call to Windows.
func ksServiceSID(service string) string {
	units := utf16.Encode([]rune(strings.ToUpper(service)))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	hash := sha1.Sum(raw)
	sid := "S-1-5-80"
	for i := 0; i < len(hash); i += 4 {
		sid += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(hash[i:])), 10)
	}
	return sid
}

// ksOnlyUser is the value of a "user" condition that matches only connections made under that identity
// (access right CC = "match a filter").
func ksOnlyUser(sid string) (*ksBlob, error) {
	sd, err := windows.SecurityDescriptorFromString("O:SYG:SYD:(A;;CC;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	return &ksBlob{size: sd.Length(), data: (*byte)(unsafe.Pointer(sd))}, nil
}

// ksAddrs turns prefixes of one IP version into conditions on an address field. keep: see ksAddFilters.
func ksAddrs(field *windows.GUID, prefixes []netip.Prefix, ipv6 bool, keep *[]any) []ksCondition {
	var list []ksCondition
	for _, p := range prefixes {
		if p.Addr().Is6() != ipv6 {
			continue
		}
		if ipv6 {
			v := &ksV6{addr: p.Addr().As16(), prefix: uint8(p.Bits())}
			*keep = append(*keep, v)
			list = append(list, ksEqual(field, ksV6AddrMask, uintptr(unsafe.Pointer(v))))
		} else {
			a := p.Addr().As4()
			v := &ksV4{addr: binary.BigEndian.Uint32(a[:]), mask: ^uint32(0) << (32 - p.Bits())}
			*keep = append(*keep, v)
			list = append(list, ksEqual(field, ksV4AddrMask, uintptr(unsafe.Pointer(v))))
		}
	}
	return list
}

// ksLayerRules lists what one layer lets through. self: the app's own program files; resolver: the "user"
// value of the Windows name resolver service (ksOnlyUser). Conditions on the same field match when any of
// them does; different fields must all match.
func ksLayerRules(self rule, resolver *ksBlob, tun []netip.Prefix, ipv6, connect bool, keep *[]any) []rule {
	loopback := rule{name: "loopback", conditions: []ksCondition{{field: ksCondFlags, match: ksMatchFlagsAll, value: ksValue{typ: ksUint32, value: ksFlagLoopback}}}, weight: ksWeightAlways}
	self.weight = ksWeightAlways
	rules := []rule{loopback, self, {name: "the local network", conditions: ksAddrs(&ksCondRemoteAddr, ksLAN, ipv6, keep), weight: ksWeightPermit}}
	if through := ksAddrs(&ksCondLocalAddr, tun, ipv6, keep); len(through) > 0 {
		rules = append(rules, rule{name: "through the tunnel", conditions: through, weight: ksWeightAlways})
	}
	if ipv6 {
		rules = append(rules, rule{name: "DHCPv6", conditions: []ksCondition{
			ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondLocalPort, ksUint16, 546), ksEqual(&ksCondRemotePort, ksUint16, 547),
		}, weight: ksWeightPermit})
		// ICMPv6 neighbor and multicast listener discovery (the type sits in the local port field)
		discovery := rule{name: "IPv6 neighbor discovery", conditions: []ksCondition{ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_ICMPV6)}, weight: ksWeightPermit}
		for _, t := range []uintptr{130, 131, 132, 133, 134, 135, 136, 137, 143} {
			discovery.conditions = append(discovery.conditions, ksEqual(&ksCondLocalPort, ksUint16, t))
		}
		rules = append(rules, discovery)
	} else {
		rules = append(rules, rule{name: "DHCP", conditions: []ksCondition{
			ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondLocalPort, ksUint16, 68), ksEqual(&ksCondRemotePort, ksUint16, 67),
		}, weight: ksWeightPermit})
	}
	if connect {
		// the local network's permit covers port 53 too: a program could ask the router's resolver, which sends
		// the names outside the tunnel (and a DNS tunnel would get out). Blocked above that permit.
		rules = append(rules, rule{name: "DNS to the local network", conditions: append([]ksCondition{
			ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_TCP),
			ksEqual(&ksCondRemotePort, ksUint16, 53),
		}, ksAddrs(&ksCondRemoteAddr, ksLAN, ipv6, keep)...), block: true, weight: ksWeightBlockDNS})
		// server names must resolve while the tunnel is down: port 53, but only for the Windows resolver
		// service (to any address, the router's too). Any program with port 53 open would have a way around
		// the tunnel.
		rules = append(rules, rule{name: "DNS of the Windows resolver", conditions: []ksCondition{
			ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_UDP), ksEqual(&ksCondProtocol, ksUint8, windows.IPPROTO_TCP),
			ksEqual(&ksCondRemotePort, ksUint16, 53),
			ksEqual(&ksCondUser, ksSDType, uintptr(unsafe.Pointer(resolver))),
		}, weight: ksWeightAlways})
	}
	return rules
}

// ksForwardTunnel names the forward layers' permit through the tunnel adapter (found again by its name when
// the adapter's LUID is renewed).
const ksForwardTunnel = "forwarded into the tunnel"

// ksForwardRules lists what a forward layer lets through: packets this PC passes on for others (virtual
// machines, WSL2, Docker, a shared connection). These layers know no program, protocol or port, so only the
// destination and the outgoing adapter. tunLUID: the tunnel adapter's LUID, nil = not there now.
// Port 53 to the local network stays open here (no port on this layer): a virtual machine set to ask the
// router directly is not covered; WSL2 and Hyper-V ask this PC (a local connection, the connect layers' rules).
func ksForwardRules(tunLUID *uint64, ipv6 bool, keep *[]any) []rule {
	rules := []rule{{name: "forwarded to the local network", conditions: ksAddrs(&ksCondDestAddr, ksLAN, ipv6, keep), weight: ksWeightPermit}}
	if tunLUID != nil {
		*keep = append(*keep, tunLUID)
		rules = append(rules, rule{name: ksForwardTunnel, conditions: []ksCondition{
			ksEqual(&ksCondForwardIf, ksUint64, uintptr(unsafe.Pointer(tunLUID))),
		}, weight: ksWeightAlways})
	}
	return rules
}

// ksTunnelLUID is the LUID of the tunnel adapter (svcTunName, the same name as the app's config builder
// uses), nil when Windows has no such adapter now. The one filter that finds the adapter by its name: a
// name that does not match leaves forwarded traffic blocked (closed, not open). Never the older name: an
// adapter this version did not make gets no permit.
func ksTunnelLUID() *uint64 {
	if ksAliasToLuid.Find() != nil {
		return nil
	}
	var luid uint64
	if r, _, _ := ksAliasToLuid.Call(uintptr(unsafe.Pointer(ksUTF16(svcTunName))), uintptr(unsafe.Pointer(&luid))); r != 0 || luid == 0 {
		return nil
	}
	return &luid
}

// ksAddForwardTunnel adds the forward layers' permit through the tunnel adapter.
func ksAddForwardTunnel(engine windows.Handle, sublayer, provider *windows.GUID, flags uint32, luid *uint64) error {
	var keep []any
	defer runtime.KeepAlive(&keep)
	for _, layer := range []struct {
		key  *windows.GUID
		ipv6 bool
	}{{&ksLayerForward4, false}, {&ksLayerForward6, true}} {
		for _, r := range ksForwardRules(luid, layer.ipv6, &keep) {
			if r.name != ksForwardTunnel {
				continue
			}
			if err := ksAdd(engine, sublayer, provider, layer.key, "permit "+r.name, flags, ksPermit, r.weight, r.conditions); err != nil {
				return err
			}
		}
	}
	return nil
}

// ksTunnelUp runs after the core started: the kill switch is usually engaged before the tunnel adapter
// exists, so the forward layers' permit through it (its LUID) is added now, replacing an older one.
// Engaged kill switch only; errors leave forwarded traffic blocked (closed, not open).
func ksTunnelUp() {
	ksMu.Lock()
	defer ksMu.Unlock()
	luid := ksTunnelLUID()
	if luid == nil {
		return
	}
	name := ksName + ": permit " + ksForwardTunnel
	named := func(f *ksFilter) bool {
		return f.display.name != nil && windows.UTF16PtrToString(f.display.name) == name
	}
	if ksDynamic != 0 {
		_ = ksInTxn(ksDynamic, func() error {
			if err := ksDeleteWhere(ksDynamic, func(f *ksFilter) bool { return f.providerKey == nil && f.sublayer == ksDynamicSub && named(f) }); err != nil {
				return err
			}
			return ksAddForwardTunnel(ksDynamic, &ksDynamicSub, nil, 0, luid)
		})
	}
	engine, err := ksOpen(false)
	if err != nil {
		return
	}
	defer ksEngineClose.Call(uintptr(engine))
	var provider unsafe.Pointer
	if ksCall(ksProviderGet, uintptr(engine), uintptr(unsafe.Pointer(&ksProviderKey)), uintptr(unsafe.Pointer(&provider))) != 0 {
		return // no strict filters (or no rights to see them)
	}
	ksFree.Call(uintptr(unsafe.Pointer(&provider)))
	_ = ksInTxn(engine, func() error {
		if err := ksDeleteWhere(engine, func(f *ksFilter) bool { return f.providerKey != nil && *f.providerKey == ksProviderKey && named(f) }); err != nil {
			return err
		}
		return ksAddForwardTunnel(engine, &ksSublayerKey, &ksProviderKey, ksPersistent, luid)
	})
}

// ksAddFilters adds the filter set to a sublayer: per layer "block everything" (ksWeightBlockAll) under
// the rules of ksLayerRules (their own weights).
func ksAddFilters(engine windows.Handle, sublayer, provider *windows.GUID, flags uint32, tun []netip.Prefix) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// the app itself and its ping worker (pings go outside the tunnel, bound to the physical adapter)
	apps := append([]string{exe}, ksExtraApps...)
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
	resolver, err := ksOnlyUser(ksServiceSID(ksResolver))
	if err != nil {
		return err
	}
	keep = append(keep, resolver)

	for _, layer := range []struct {
		key     *windows.GUID
		ipv6    bool
		connect bool
	}{
		{&ksLayerConnect4, false, true}, {&ksLayerAccept4, false, false},
		{&ksLayerConnect6, true, true}, {&ksLayerAccept6, true, false},
	} {
		for _, r := range ksLayerRules(self, resolver, tun, layer.ipv6, layer.connect, &keep) {
			name, action := "permit "+r.name, uint32(ksPermit)
			if r.block {
				name, action = "block "+r.name, ksBlock
			}
			if err := ksAdd(engine, sublayer, provider, layer.key, name, flags, action, r.weight, r.conditions); err != nil {
				return err
			}
		}
		if err := ksAdd(engine, sublayer, provider, layer.key, "block the rest", flags, ksBlock, ksWeightBlockAll, nil); err != nil {
			return err
		}
	}

	// forwarded traffic: the tunnel's permit only when its adapter is there now (a refresh while connected),
	// else ksTunnelUp adds it once the core has started
	tunLUID := ksTunnelLUID()
	for _, layer := range []struct {
		key  *windows.GUID
		ipv6 bool
	}{{&ksLayerForward4, false}, {&ksLayerForward6, true}} {
		for _, r := range ksForwardRules(tunLUID, layer.ipv6, &keep) {
			if err := ksAdd(engine, sublayer, provider, layer.key, "permit "+r.name, flags, ksPermit, r.weight, r.conditions); err != nil {
				return err
			}
		}
		if err := ksAdd(engine, sublayer, provider, layer.key, "block the rest (forwarded)", flags, ksBlock, ksWeightBlockAll, nil); err != nil {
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

// afterCoreStart: Start calls it once the core runs (the tunnel adapter exists now).
func afterCoreStart() {
	ksTunnelUp()
	hvTunnelUp()
}
