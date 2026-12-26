package portscan

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/JoshuaMart/FastRecon/internal/ratelimit"
	"github.com/JoshuaMart/FastRecon/internal/report"
)

// call is one pass the stubbed scan was asked for.
type call struct {
	addresses []string
	ports     string
	once      bool
}

// answers stubs the network: what an address does on every port of a pass.
type answers map[string]outcome

func (a answers) scanner(t *testing.T, first string, calls *[]call) *Scanner {
	t.Helper()
	s := newScanner(t, true, nil)
	s.ports = portSpec{List: "22,80,443,9443"}
	s.opts.FirstPorts = first
	s.scan = func(_ context.Context, addresses []string, spec portSpec, _ *ratelimit.Limiter) (scanResult, error) {
		*calls = append(*calls, call{slices.Clone(addresses), spec.List, spec.Once})
		ports, err := expandExpression(spec.List)
		if err != nil {
			return scanResult{}, err
		}
		res := scanResult{open: map[string][]int{}, tally: map[string]*report.Scan{}}
		for _, addr := range addresses {
			for _, p := range ports {
				count(res.tally, addr, a[addr])
				if a[addr] == outcomeOpen {
					res.open[addr] = append(res.open[addr], p)
				}
			}
		}
		return res, nil
	}
	return s
}

func live(addresses ...string) []report.Host {
	hosts := make([]report.Host, len(addresses))
	for i, a := range addresses {
		hosts[i] = report.Host{Host: fmt.Sprintf("h%d.example.com", i), Status: report.StatusLive, Addresses: []string{a}}
	}
	return hosts
}

// Only silence spares an address the other ports. A refusal is an answer, and
// a probe that never left (no IPv6 route, a local limit) says nothing of it.
func TestOnlySilentAddressesSkipTheOtherPorts(t *testing.T) {
	var calls []call
	s := answers{
		"10.0.0.1": outcomeOpen, "10.0.0.2": outcomeRefused, "10.0.0.3": outcomeFiltered, "10.0.0.4": outcomeUnknown,
	}.scanner(t, "80,443,8080", &calls)

	got, err := s.Scan(context.Background(), live("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"))
	if err != nil {
		t.Fatal(err)
	}
	// 8080 is not in the selection, so it is not scanned.
	want := []call{
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}, "80,443", true},
		{[]string{"10.0.0.1", "10.0.0.2", "10.0.0.4"}, "22,9443", false},
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("passes = %+v, want %+v", calls, want)
	}
	for i, scanned := range []int{4, 4, 2, 4} {
		if got.Hosts[i].Scan == nil || got.Hosts[i].Scan.Scanned != scanned {
			t.Errorf("%s: scan = %+v, want %d ports", got.Hosts[i].Addresses, got.Hosts[i].Scan, scanned)
		}
	}
	if len(got.Hosts[0].Ports) != 4 {
		t.Errorf("ports = %+v, want both passes", got.Hosts[0].Ports)
	}
	if got.Truncated || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "1 of 4 address(es) did not answer on ports 80,443 ") {
		t.Errorf("truncated %v, warnings = %q; want the silent address counted", got.Truncated, got.Warnings)
	}
}

// Without a port to spare, a first pass would only cost the retries.
func TestOnePassWhenThereIsNothingToSpare(t *testing.T) {
	for _, first := range []string{"", "8080", "1-65535"} {
		var calls []call
		s := answers{"10.0.0.1": outcomeFiltered}.scanner(t, first, &calls)
		got, err := s.Scan(context.Background(), live("10.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		if len(calls) != 1 || calls[0].ports != "22,80,443,9443" || calls[0].once || len(got.Warnings) != 0 {
			t.Errorf("first ports %q: passes = %+v, warnings = %q; want the whole selection, retried", first, calls, got.Warnings)
		}
	}
}

// A deadline must leave whole hosts out, not every host half scanned: the ones
// it did not reach carry no sweep at all.
func TestADeadlineLeavesHostsUntouched(t *testing.T) {
	addresses := make([]string, firstPassChunk+1)
	seen := answers{}
	for i := range addresses {
		addresses[i] = fmt.Sprintf("10.1.%d.%d", i/250, i%250)
		seen[addresses[i]] = outcomeOpen
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []call
	s := seen.scanner(t, "80", &calls)
	pass := s.scan
	s.scan = func(ctx context.Context, a []string, spec portSpec, l *ratelimit.Limiter) (scanResult, error) {
		res, err := pass(ctx, a, spec, l)
		if len(calls) == 2 { // the first chunk is through
			cancel()
		}
		return res, err
	}
	got, err := s.Scan(ctx, live(addresses...))
	if err != nil {
		t.Fatal(err)
	}
	whole, untouched := 0, 0
	for _, h := range got.Hosts {
		switch {
		case h.Scan == nil:
			untouched++
		case h.Scan.Scanned == 4:
			whole++
		}
	}
	if whole != firstPassChunk || untouched != 1 || !got.Truncated {
		t.Errorf("%d whole, %d untouched, truncated %v; want %d and 1", whole, untouched, got.Truncated, firstPassChunk)
	}
}

// An address whose first pass was cut short was not heard out: it is not
// counted as silent.
func TestAFirstPassCutShortCallsNobodySilent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []call
	s := answers{"10.0.0.1": outcomeFiltered}.scanner(t, "80", &calls)
	pass := s.scan
	s.scan = func(ctx context.Context, a []string, spec portSpec, l *ratelimit.Limiter) (scanResult, error) {
		cancel()
		return pass(ctx, a, spec, l)
	}
	got, err := s.Scan(ctx, live("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || strings.Contains(strings.Join(got.Warnings, " "), "did not answer") {
		t.Errorf("passes = %+v, warnings = %q", calls, got.Warnings)
	}
}

// The retries are what a silent address costs: the first pass makes none.
func TestAPortTriedOnceIsNotRetried(t *testing.T) {
	s := &Scanner{opts: Options{Timeout: time.Nanosecond, Retries: 1 << 20, Logger: discardLogger()}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if got := s.probe(ctx, target{"127.0.0.1", 9}, true); got != outcomeFiltered || ctx.Err() != nil {
		t.Errorf("tried once = %v, %v; want filtered after one dial", got, ctx.Err())
	}
	if s.probe(ctx, target{"127.0.0.1", 9}, false); ctx.Err() == nil {
		t.Error("the other ports lost their retries")
	}
}

func TestNewRejectsBadFirstPorts(t *testing.T) {
	_, err := New(Options{Mode: ModeConnect, Ports: "80", FirstPorts: "80,web", Concurrency: 1, Rate: 1, Timeout: time.Second, Logger: discardLogger()})
	if err == nil || !strings.Contains(err.Error(), "first-ports") {
		t.Errorf("err = %v, want the option named", err)
	}
}
