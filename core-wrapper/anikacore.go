// Package anikacore is our thin wrapper around the official Xray-core.
// Stock core, no patches. Android: the VpnService fd goes to the stock `tun`
// inbound through the env key xray.tun.fd; sockets are protected by callback.
package anikacore

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core"
	featstats "github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
)

// Protector is implemented by the app (Android: VpnService.protect).
type Protector interface {
	Protect(fd int) bool
}

var (
	mu        sync.Mutex
	inst      *core.Instance
	protector Protector
	hookOnce  sync.Once
)

// Version returns the Xray-core version built into the library.
func Version() string {
	return core.Version()
}

func protectControl(network, address string, c syscall.RawConn) error {
	p := protector
	if p == nil {
		return nil
	}
	ok := true
	err := c.Control(func(fd uintptr) { ok = p.Protect(int(fd)) })
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("socket protect failed")
	}
	return nil
}

// SetProtector registers the socket protect callback for every socket the core opens.
func SetProtector(p Protector) {
	protector = p
	hookOnce.Do(func() {
		internet.RegisterDialerController(protectControl)
		internet.RegisterListenerController(protectControl)
	})
}

// SetSystemDNS makes the core resolve server host names through these servers
// ("ip,ip", the DNS of the physical network) on protected sockets, outside the tunnel.
func SetSystemDNS(servers string) {
	var list []string
	for _, s := range strings.Split(servers, ",") {
		if s = strings.TrimSpace(s); s != "" {
			list = append(list, net.JoinHostPort(s, "53"))
		}
	}
	if len(list) == 0 {
		return
	}
	var n int
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Control: protectControl}
			n++
			return d.DialContext(ctx, network, list[n%len(list)])
		},
	}
}

// SetAssetDir sets the folder with geoip.dat / geosite.dat.
func SetAssetDir(dir string) {
	os.Setenv("xray.location.asset", dir)
}

// Start runs the core with one full Xray JSON config.
func Start(configJSON string) error {
	mu.Lock()
	defer mu.Unlock()
	if inst != nil {
		return errors.New("core already running")
	}
	cfg, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return err
	}
	i, err := core.New(cfg)
	if err != nil {
		return err
	}
	if err := i.Start(); err != nil {
		i.Close()
		return err
	}
	inst = i
	return nil
}

// StartWithTunFd runs the core; its `tun` inbound reads from the given fd
// (Android VpnService). The core works on a duplicate, the caller keeps the fd.
func StartWithTunFd(configJSON string, fd int) error {
	os.Setenv("xray.tun.fd", strconv.Itoa(fd))
	return Start(configJSON)
}

// Stop stops the core. Safe to call when it is not running.
func Stop() error {
	mu.Lock()
	defer mu.Unlock()
	if inst == nil {
		return nil
	}
	err := inst.Close()
	inst = nil
	return err
}

// Traffic returns "<uplink> <downlink>": bytes through our inbounds (tun, local proxy) since the
// core start, read in-process from the core's counters (inbound>>>...>>>traffic; no
// API port). "" = the core is not running or is starting / stopping right now.
func Traffic() string {
	if !mu.TryLock() {
		return ""
	}
	i := inst
	mu.Unlock()
	if i == nil {
		return ""
	}
	m, ok := i.GetFeature(featstats.ManagerType()).(*appstats.Manager)
	if !ok || m == nil {
		return ""
	}
	var up, down int64
	m.VisitCounters(func(name string, c featstats.Counter) bool {
		if strings.HasPrefix(name, "inbound>>>") {
			if strings.HasSuffix(name, ">>>traffic>>>uplink") {
				up += c.Value()
			} else if strings.HasSuffix(name, ">>>traffic>>>downlink") {
				down += c.Value()
			}
		}
		return true
	})
	return strconv.FormatInt(up, 10) + " " + strconv.FormatInt(down, 10)
}

// IsRunning reports whether the core is started.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return inst != nil
}
