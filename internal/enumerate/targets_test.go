package enumerate

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func loadOpts(o TargetOptions) TargetOptions {
	o.Logger = discardLogger()
	if o.sleep == nil {
		o.sleep = func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil }
	}
	return o
}

func TestNormalizeTargetKeepsHostsOutsideAnyRoot(t *testing.T) {
	// A verification list legitimately spans several apexes of one perimeter.
	ok := map[string]string{
		"API.Example.com":    "api.example.com",
		"api.example.com.":   "api.example.com",
		"*.dev.example.com":  "dev.example.com",
		"  www.other.net  ":  "www.other.net",
		"_dmarc.example.com": "_dmarc.example.com",
	}
	for in, want := range ok {
		got, valid := normalizeTarget(in)
		if !valid || got != want {
			t.Errorf("normalizeTarget(%q) = %q,%v want %q", in, got, valid, want)
		}
	}

	// A port would make the run-level port selection ambiguous.
	for _, in := range []string{"", "localhost", "http://x.example.com", "x.example.com:8080", "a b.example.com", "a..b.example.com"} {
		if got, valid := normalizeTarget(in); valid {
			t.Errorf("normalizeTarget(%q) = %q, want it rejected", in, got)
		}
	}
}

func TestLoadTargetsMergesAndDeduplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("# comment\n\nb.example.com\na.example.com\nB.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := LoadTargets(context.Background(), loadOpts(TargetOptions{
		Inline: []string{"c.example.com"},
		File:   path,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"a.example.com", "b.example.com", "c.example.com"}) {
		t.Errorf("targets = %v, want them merged, deduplicated and sorted", got)
	}
}

// A host dropped for a formatting reason is a host that is never queried, and
// nothing downstream would say so.
func TestMalformedTargetsFailTheRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("good.example.com\nhttp://bad/x\nnope:8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadTargets(context.Background(), loadOpts(TargetOptions{File: path}))
	if err == nil {
		t.Fatal("a malformed entry was silently skipped")
	}
	for _, want := range []string{"http://bad/x", "nope:8080"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

func TestEmptyTargetListRefusesToStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("# nothing but comments\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTargets(context.Background(), loadOpts(TargetOptions{File: path})); err == nil {
		t.Error("an empty list was accepted")
	}
}

// A silently shortened list turns hosts that were never queried into hosts
// that did not answer.
func TestOversizedListFailsRatherThanTruncating(t *testing.T) {
	body := strings.Repeat("host.example.com\n", (maxTargetListBytes/17)+64)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	// The test server uses a self-signed certificate, so this exercises the
	// size guard through the same code path a real fetch takes.
	_, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL}))
	if err == nil {
		t.Fatal("an oversized list was accepted")
	}
}

// A list often lives on an internal service with no certificate.
func TestTargetsURLAcceptsPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("api.example.com\n# comment\n\nwww.other.net\n"))
	}))
	defer srv.Close()

	got, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL}))
	if err != nil {
		t.Fatalf("LoadTargets over http: %v", err)
	}
	if want := []string{"api.example.com", "www.other.net"}; !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
}

// A bearer token over plaintext is readable in transit, which the run says
// rather than leaving it to be discovered.
func TestTargetsURLWarnsWhenHeadersGoOverPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("api.example.com\n"))
	}))
	defer srv.Close()

	var logged bytes.Buffer
	opts := TargetOptions{
		URL:     srv.URL,
		Headers: []string{"Authorization: Bearer s3cret"},
		Logger:  slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})),
	}
	if _, err := LoadTargets(context.Background(), opts); err != nil {
		t.Fatalf("LoadTargets: %v", err)
	}
	if !strings.Contains(logged.String(), "clear text") {
		t.Errorf("logs = %q, want a plaintext-header warning", logged.String())
	}
	if strings.Contains(logged.String(), "s3cret") {
		t.Error("the warning leaked the header value it warns about")
	}
}

func TestTargetsURLRejectsOtherSchemes(t *testing.T) {
	for _, raw := range []string{"file:///etc/hosts", "ftp://example.com/targets.txt", "targets.txt"} {
		_, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: raw}))
		if err == nil || !strings.Contains(err.Error(), "http or https") {
			t.Errorf("%s: err = %v, want a refusal naming http or https", raw, err)
		}
	}
}

func TestListEnumeratorQueriesNoSource(t *testing.T) {
	l, err := NewList([]string{"a.example.com", "b.example.com"}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	got, err := l.Enumerate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Hosts) != 2 {
		t.Errorf("hosts = %v", got.Hosts)
	}
	if len(got.Sources) != 0 {
		t.Errorf("sources = %v, want none: no source was queried", got.Sources)
	}
	if len(got.HostSources) != 0 {
		t.Errorf("host sources = %v, want none in targets mode", got.HostSources)
	}
}

func TestNewListRefusesAnEmptyList(t *testing.T) {
	if _, err := NewList(nil, discardLogger()); err == nil {
		t.Error("NewList accepted an empty list")
	}
}

// The list often comes from the service that started the run, which may be
// restarting: a run lost for a few seconds of 404 at its proxy is a run nobody
// starts again.
func TestTargetsURLWaitsForAServiceThatRestarts(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		kind   string
		fails  int32 // before the list is served
		want   int32 // attempts
	}{
		"a proxy that does not route it yet": {http.StatusNotFound, "text/plain", 3, 4},
		"a bad gateway":                      {http.StatusBadGateway, "text/html", 1, 2},
		"never back":                         {http.StatusNotFound, "text/plain", 100, targetRetries + 1},
		"its own 404":                        {http.StatusNotFound, "application/json", 100, 1},
		"a wrong token":                      {http.StatusUnauthorized, "application/json", 100, 1},
	} {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) <= tc.fails {
				w.Header().Set("Content-Type", tc.kind)
				w.WriteHeader(tc.status)
				return
			}
			_, _ = w.Write([]byte("api.example.com\n"))
		}))
		var waited time.Duration
		got, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL, sleep: func(_ context.Context, d time.Duration) bool {
			waited += d
			return true
		}}))
		srv.Close()
		if n := attempts.Load(); n != tc.want {
			t.Errorf("%s: %d attempts, want %d", name, n, tc.want)
		}
		if served := tc.fails < 100; served != (err == nil) || served != (len(got) == 1) {
			t.Errorf("%s: hosts = %v, err = %v", name, got, err)
		}
		// A container is routed again some ten seconds after its restart.
		if tc.want == targetRetries+1 && waited < 15*time.Second {
			t.Errorf("%s: gave up after %s", name, waited)
		}
	}
}

// The run's end is not worth waiting past.
func TestTargetsURLStopsWithTheRun(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	_, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL, sleep: func(context.Context, time.Duration) bool { return false }}))
	if err == nil || !strings.Contains(err.Error(), "502") || attempts.Load() != 1 {
		t.Errorf("%d attempts, err = %v", attempts.Load(), err)
	}
}

// A custom header is re-sent on a cross-host redirect by the standard client,
// and an https list redirected to http would carry it in clear text after the
// plaintext check had already passed.
func TestTargetsURLRefusesToCarryHeadersAcrossARedirect(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leaked.Store(true)
		}
		_, _ = w.Write([]byte("api.example.com\n"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/targets.txt", http.StatusFound)
	}))
	defer srv.Close()

	_, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL, Headers: []string{"X-Api-Key: s3cret"}}))
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("err = %v, want the redirect refused", err)
	}
	if leaked.Load() {
		t.Error("the header reached the redirect target")
	}

	// Without a header there is nothing to leak, and a moved list still loads.
	got, err := LoadTargets(context.Background(), loadOpts(TargetOptions{URL: srv.URL}))
	if err != nil || !slices.Equal(got, []string{"api.example.com"}) {
		t.Errorf("hosts = %v, err = %v, want the redirect followed", got, err)
	}
}
