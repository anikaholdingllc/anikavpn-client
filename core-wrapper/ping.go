package anikacore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// PingTagPrefix marks the outbounds PingBatch measures ("ping-0", "ping-1", ...).
const PingTagPrefix = "ping-"

// PingBatch measures many servers at once in ONE core instance of its own (not the
// tunnel's core): configJSON holds one outbound per server, tagged "ping-<n>"; all of them are measured at the
// same time, each through its own tag. Returns one line per server, "<tag> <ms>", ms = -1 for no answer, in the
// order of the outbounds. The app runs this in a worker process (Android: :ping0..3 with protected sockets;
// Windows: anika-ping.exe), never in the tunnel's process.
func PingBatch(configJSON string, url string, timeoutMs int64) (string, error) {
	// Each server gets a routing rule "inbound tag in-<tag> -> outbound <tag>"; a request marked with that inbound
	// tag (no real inbound is opened) goes through that server only. The rules replace any routing of the config.
	var cfg map[string]any
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", err
	}
	obs, _ := cfg["outbounds"].([]any)
	var tags []string
	var rules []any
	for _, o := range obs {
		ob, _ := o.(map[string]any)
		tag, _ := ob["tag"].(string)
		if strings.HasPrefix(tag, PingTagPrefix) {
			tags = append(tags, tag)
			rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"in-" + tag}, "outboundTag": tag})
		}
	}
	cfg["routing"] = map[string]any{"domainStrategy": "AsIs", "rules": rules}
	full, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	inst, err := startPingCore(string(full))
	if err != nil {
		return "", err
	}
	defer inst.Close()
	res := make([]int64, len(tags))
	why := make([]string, len(tags))
	// All servers open their way first; the timed requests start when every one is open (or failed): handshakes
	// of other servers running at the same time made the numbers jump (France 51 -> 190 ms in the first try).
	var opened sync.WaitGroup
	opened.Add(len(tags))
	allOpen := make(chan struct{})
	go func() { opened.Wait(); close(allOpen) }()
	var wg sync.WaitGroup
	for i, tag := range tags {
		wg.Add(1)
		go func(i int, tag string) {
			defer wg.Done()
			dial := func(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
				return core.Dial(session.ContextWithInbound(ctx, &session.Inbound{Tag: "in-" + tag}), inst, dest)
			}
			var once sync.Once
			done := func() { once.Do(opened.Done) }
			defer done()
			ms, err := measure(dial, url, timeoutMs, func() {
				done()
				// a dead server (it waits for its timeout) must not hold the others long
				select {
				case <-allOpen:
				case <-time.After(1500 * time.Millisecond):
				}
			})
			if err != nil {
				ms = -1
				why[i] = strings.ReplaceAll(err.Error(), "\n", " ")
			}
			res[i] = ms
		}(i, tag)
	}
	wg.Wait()
	var b strings.Builder
	for i, tag := range tags {
		// "<tag> <ms>" and, for a failure, the reason (the core's text, no keys in it)
		b.WriteString(strings.TrimSpace(tag + " " + strconv.FormatInt(res[i], 10) + " " + why[i]) + "\n")
	}
	return b.String(), nil
}

// PingConfig measures one server: the default (first) outbound of configJSON, in a core instance of its own.
func PingConfig(configJSON string, url string, timeoutMs int64) (int64, error) {
	inst, err := startPingCore(configJSON)
	if err != nil {
		return 0, err
	}
	defer inst.Close()
	return measure(func(ctx context.Context, dest xnet.Destination) (net.Conn, error) { return core.Dial(ctx, inst, dest) }, url, timeoutMs, nil)
}

func startPingCore(configJSON string) (*core.Instance, error) {
	cfg, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return nil, err
	}
	inst, err := core.New(cfg)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		inst.Close()
		return nil, err
	}
	return inst, nil
}

// measure: HTTP GETs of url through dial within timeoutMs. The first request opens the way (server handshake, TLS
// to the test site: several round trips) and only proves the server works. Then [opened] (a batch waits there for
// its other servers). The delay is the best of three more requests on that open connection: one round trip
// through the server (a cold request takes several times longer).
func measure(dial func(context.Context, xnet.Destination) (net.Conn, error), url string, timeoutMs int64, opened func()) (int64, error) {
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := xnet.ParseDestination(network + ":" + addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, dest)
		},
		MaxIdleConnsPerHost: 1,
		Proxy:               nil,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}
	get := func(ctx context.Context) (int64, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				return 0, errors.New("timeout")
			}
			return 0, err
		}
		ms := time.Since(start).Milliseconds()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return ms, nil
	}
	// the way open: [timeout]; the timed requests get a [timeout] of their own (waiting at [opened] costs nothing)
	open, cancelOpen := context.WithTimeout(context.Background(), timeout)
	_, err := get(open)
	cancelOpen()
	if err != nil {
		return 0, err
	}
	if opened != nil {
		opened()
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	best := int64(-1)
	for i := 0; i < 3; i++ {
		ms, err := get(ctx)
		if err != nil {
			break
		}
		if best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		return 0, errors.New("no answer after the first request")
	}
	if best < 1 {
		best = 1
	}
	return best, nil
}
