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
	"sort"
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
	endCheck  context.CancelFunc // ends steadyBalancer of the running core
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
func Start(configJSON string) error { return startWith(configJSON, nil) }

// startWith: Start; prepare (nil = none) gets the core when it is made and not running yet.
func startWith(configJSON string, prepare func(*core.Instance) error) error {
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
	if prepare != nil {
		if err := prepare(i); err != nil {
			i.Close()
			return err
		}
	}
	if err := i.Start(); err != nil {
		i.Close()
		return err
	}
	inst = i
	ctx, cancel := context.WithCancel(context.Background())
	endCheck = cancel
	go steadyBalancer(ctx, i, configJSON)
	afterCoreStart()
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
	endCheck()
	beforeCoreStop()
	err := inst.Close()
	inst = nil
	return err
}

// Traffic returns "<uplink> <downlink>": bytes through our inbounds (tun, local proxy) since the
// core start, read in-process from the core's counters (inbound>>>...>>>traffic; no
// API port). "" = the core is not running or is starting / stopping right now.
func Traffic() string {
	m := statsManager()
	if m == nil {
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

// statsManager returns the running core's counters; nil = the core is not running or is
// starting / stopping right now.
func statsManager() *appstats.Manager {
	if !mu.TryLock() {
		return nil
	}
	i := inst
	mu.Unlock()
	if i == nil {
		return nil
	}
	m, _ := i.GetFeature(featstats.ManagerType()).(*appstats.Manager)
	return m
}

// TrafficByOutbound returns one line per outbound that has carried traffic:
// "<uplink> <downlink> <tag>\n" (bytes since the core start, the tag last: it may hold
// spaces), sorted by tag. Read in-process from the core's counters
// (outbound>>>TAG>>>traffic>>>...; no API port). The caller picks the tags of the servers it
// wants: direct traffic and the other servers of a balancer stay apart.
// "" = the core is not running, is starting / stopping right now, or nothing has left yet.
func TrafficByOutbound() string {
	m := statsManager()
	if m == nil {
		return ""
	}
	return outboundLines(m)
}

const (
	outboundPrefix = "outbound>>>"
	uplinkSuffix   = ">>>traffic>>>uplink"
	downlinkSuffix = ">>>traffic>>>downlink"
)

func outboundLines(m *appstats.Manager) string {
	type pair struct{ up, down int64 }
	byTag := map[string]*pair{}
	at := func(tag string) *pair {
		p := byTag[tag]
		if p == nil {
			p = &pair{}
			byTag[tag] = p
		}
		return p
	}
	m.VisitCounters(func(name string, c featstats.Counter) bool {
		rest, ok := strings.CutPrefix(name, outboundPrefix)
		if !ok {
			return true
		}
		if tag, ok := strings.CutSuffix(rest, uplinkSuffix); ok {
			at(tag).up += c.Value()
		} else if tag, ok := strings.CutSuffix(rest, downlinkSuffix); ok {
			at(tag).down += c.Value()
		}
		return true
	})
	tags := make([]string, 0, len(byTag))
	for tag := range byTag {
		// a line break in a tag would break the lines: such a tag is not ours
		if tag != "" && !strings.ContainsAny(tag, "\r\n") {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	var b strings.Builder
	for _, tag := range tags {
		p := byTag[tag]
		b.WriteString(strconv.FormatInt(p.up, 10))
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(p.down, 10))
		b.WriteByte(' ')
		b.WriteString(tag)
		b.WriteByte('\n')
	}
	return b.String()
}

// IsRunning reports whether the core is started.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return inst != nil
}
