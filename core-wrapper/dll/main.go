// Windows DLL of the core: C exports over package anikacore (same calls as the AAR,
// minus Android-only SetProtector / StartWithTunFd). Build: ..\build-windows.ps1.
// Strings in: UTF-8, owned by the caller. Strings out: free with AnikaFreeString.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"strconv"
	"unsafe"

	"anikacore"
)

func errStr(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

// AnikaVersion returns the Xray-core version. Free with AnikaFreeString.
//
//export AnikaVersion
func AnikaVersion() *C.char { return C.CString(anikacore.Version()) }

// AnikaSetAssetDir sets the folder with geoip.dat / geosite.dat.
//
//export AnikaSetAssetDir
func AnikaSetAssetDir(dir *C.char) { anikacore.SetAssetDir(C.GoString(dir)) }

// AnikaSetSystemDNS sets DNS servers ("ip,ip") for resolving server host names.
//
//export AnikaSetSystemDNS
func AnikaSetSystemDNS(servers *C.char) { anikacore.SetSystemDNS(C.GoString(servers)) }

// AnikaStart runs the core with a full Xray JSON config. NULL = OK, else error text.
//
//export AnikaStart
func AnikaStart(configJSON *C.char) *C.char { return errStr(anikacore.Start(C.GoString(configJSON))) }

// AnikaStop stops the core. NULL = OK, else error text.
//
//export AnikaStop
func AnikaStop() *C.char { return errStr(anikacore.Stop()) }

// AnikaIsRunning returns 1 when the core is started, else 0.
//
//export AnikaIsRunning
func AnikaIsRunning() C.int {
	if anikacore.IsRunning() {
		return 1
	}
	return 0
}

// AnikaTraffic returns "<uplink> <downlink>" bytes since the core start, or "" when it is not
// running. Free with AnikaFreeString.
//
//export AnikaTraffic
func AnikaTraffic() *C.char { return C.CString(anikacore.Traffic()) }

// AnikaTrafficByOutbound returns one line per outbound, "<uplink> <downlink> <tag>\n" (bytes
// since the core start), or "" when the core is not running. Free with AnikaFreeString.
//
//export AnikaTrafficByOutbound
func AnikaTrafficByOutbound() *C.char { return C.CString(anikacore.TrafficByOutbound()) }

// AnikaKillSwitchOn engages the kill switch (..\killswitch_windows.go). persistent 0 = soft
// (dies with the process), 1 = strict (stays until AnikaKillSwitchOff). tun4 / tun6: the
// tunnel's subnets as CIDR or "". NULL = OK, else error text.
//
//export AnikaKillSwitchOn
func AnikaKillSwitchOn(persistent C.int, tun4 *C.char, tun6 *C.char) *C.char {
	return errStr(anikacore.KillSwitchOn(persistent != 0, C.GoString(tun4), C.GoString(tun6)))
}

// AnikaKillSwitchOff removes the kill switch of both modes. NULL = OK, else error text.
//
//export AnikaKillSwitchOff
func AnikaKillSwitchOff() *C.char { return errStr(anikacore.KillSwitchOff()) }

// AnikaUninstallCleanup: for the uninstaller, after the tunnel service has stopped and before it is deleted: removes the
// kill switch of both modes and puts the Hyper-V firewall values back. name: the app's name. NULL = OK, else error text.
//
//export AnikaUninstallCleanup
func AnikaUninstallCleanup(name *C.char) *C.char {
	return errStr(anikacore.UninstallCleanup(C.GoString(name)))
}

// AnikaKillSwitchState: bit 0 = soft on in this process, bit 1 = strict filters in Windows, -1 = unknown.
//
//export AnikaKillSwitchState
func AnikaKillSwitchState() C.int { return C.int(anikacore.KillSwitchState()) }

// AnikaPing measures one server (anikacore.PingConfig): "<ms>" or "error: <text>". Called by the ping
// worker anika-ping.exe (..\worker), not by the app process. Free with AnikaFreeString.
//
//export AnikaPing
func AnikaPing(configJSON *C.char, url *C.char, timeoutMs C.int) *C.char {
	ms, err := anikacore.PingConfig(C.GoString(configJSON), C.GoString(url), int64(timeoutMs))
	if err != nil {
		return C.CString("error: " + err.Error())
	}
	return C.CString(strconv.FormatInt(ms, 10))
}

// AnikaPingBatch measures many servers at once in one core (anikacore.PingBatch): "<tag> <ms>" lines, or
// "error: <text>". Called by anika-ping.exe. Free with AnikaFreeString.
//
//export AnikaPingBatch
func AnikaPingBatch(configJSON *C.char, url *C.char, timeoutMs C.int) *C.char {
	out, err := anikacore.PingBatch(C.GoString(configJSON), C.GoString(url), int64(timeoutMs))
	if err != nil {
		return C.CString("error: " + err.Error())
	}
	return C.CString(out)
}

// AnikaServiceRun runs the tunnel service (..\service_windows.go) until AnikaServiceStop or until it is idle.
// Called by anika-service.exe (..\worker), not by the app. launcher: full path of the app's program file.
// Returns the process exit code.
//
//export AnikaServiceRun
func AnikaServiceRun(launcher *C.char) C.int { return C.int(anikacore.RunService(C.GoString(launcher))) }

// AnikaServiceStop makes AnikaServiceRun return.
//
//export AnikaServiceStop
func AnikaServiceStop() { anikacore.StopService() }

// AnikaFreeString frees a string returned by this DLL.
//
//export AnikaFreeString
func AnikaFreeString(s *C.char) { C.free(unsafe.Pointer(s)) }

func main() {}
