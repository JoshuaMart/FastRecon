package enumerate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/JoshuaMart/FastRecon/internal/httpretry"
	"github.com/JoshuaMart/FastRecon/internal/pipeline"
	"github.com/JoshuaMart/FastRecon/internal/report"
	"github.com/JoshuaMart/FastRecon/internal/secrets"
	"github.com/JoshuaMart/FastRecon/internal/version"
)

// maxTargetListBytes caps a fetched list. Unlike the resolver list this is a
// hard limit, not a truncation: a silently shortened target list turns hosts
// that were never queried into hosts that did not answer.
const maxTargetListBytes = 32 << 20

// targetRetries is how many more times a list is asked for. The waits add up to
// 15 to 31 seconds, which a service that restarts behind its proxy fits in.
const targetRetries = 5

// TargetOptions describes where the host list comes from. Sources are merged.
type TargetOptions struct {
	Inline   []string
	File     string
	URL      string
	Headers  []string
	Timeout  time.Duration
	Redactor *secrets.Redactor
	Logger   *slog.Logger
	// sleep is the wait between attempts, replaced in tests.
	sleep func(ctx context.Context, d time.Duration) bool
}

// LoadTargets assembles the host list.
func LoadTargets(ctx context.Context, opts TargetOptions) ([]string, error) {
	if opts.Redactor == nil {
		opts.Redactor = secrets.NewRedactor(nil)
	}

	var (
		raw  []string
		errs []error
	)
	raw = append(raw, opts.Inline...)

	if opts.File != "" {
		lines, err := readTargetFile(opts.File)
		if err != nil {
			errs = append(errs, err)
		}
		raw = append(raw, lines...)
		opts.Logger.Debug("targets loaded", "source", opts.File, "count", len(lines))
	}
	if opts.URL != "" {
		lines, err := fetchTargetList(ctx, opts)
		if err != nil {
			errs = append(errs, errors.New(opts.Redactor.RedactError(err)))
		}
		raw = append(raw, lines...)
		opts.Logger.Debug("targets loaded", "source", opts.Redactor.Redact(opts.URL), "count", len(lines))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}

	hosts, malformed := parseTargets(raw)
	// Named and fatal, not skipped: a host dropped for a formatting reason is
	// a host that is never queried, and nothing downstream would say so.
	if len(malformed) > 0 {
		return nil, fmt.Errorf("targets: %d unusable entr%s: %s",
			len(malformed), plural(len(malformed)), strings.Join(sample(malformed, 5), ", "))
	}
	if len(hosts) == 0 {
		return nil, errors.New("targets: the list is empty")
	}
	return hosts, nil
}

func readTargetFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read targets file: %w", err)
	}
	defer func() { _ = f.Close() }()

	out, err := scanLines(f)
	if err != nil {
		return nil, fmt.Errorf("read targets file %s: %w", path, err)
	}
	return out, nil
}

// fetchTargetList downloads a host list, for deployments with no volume.
func fetchTargetList(ctx context.Context, opts TargetOptions) ([]string, error) {
	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("targets url %q: %w", opts.URL, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if len(opts.Headers) > 0 {
			// A credential over plaintext is readable in transit.
			opts.Logger.Warn("targets url uses http: the headers are sent in clear text",
				"url", opts.Redactor.Redact(opts.URL))
		}
	default:
		return nil, fmt.Errorf("targets url %q must use http or https", opts.URL)
	}

	sleep := opts.sleep
	if sleep == nil {
		sleep = httpretry.Sleep
	}
	for attempt := 1; ; attempt++ {
		lines, wait, err := fetchOnce(ctx, opts)
		if err == nil || wait < 0 || attempt > targetRetries {
			return lines, err
		}
		wait = httpretry.Backoff(attempt, wait)
		opts.Logger.Warn("targets not served, trying again", "attempt", attempt, "wait", wait.String(),
			"error", opts.Redactor.RedactError(err))
		if !sleep(ctx, wait) {
			return nil, err
		}
	}
}

// fetchOnce makes one attempt. On an error, wait is what the server asked for
// before the next one, zero when it did not say, and negative when another
// attempt would fail alike.
func fetchOnce(ctx context.Context, opts TargetOptions) (lines []string, wait time.Duration, err error) {
	const final = -1
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return nil, final, fmt.Errorf("targets url: %w", err)
	}
	req.Header.Set("User-Agent", version.UserAgent())
	for _, h := range opts.Headers {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			return nil, final, fmt.Errorf("targets header %q must be in 'Name: value' form", h)
		}
		req.Header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}

	resp, err := targetClient(opts).Do(req)
	if err != nil {
		wait = 0
		if errors.Is(err, errRedirect) {
			wait = final
		}
		return nil, wait, fmt.Errorf("fetch targets: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		wait = final
		if httpretry.Retryable(resp) {
			wait = httpretry.After(resp)
		}
		return nil, wait, fmt.Errorf("fetch targets: unexpected status %s", resp.Status)
	}

	// One byte past the cap, so an oversized list is detected rather than cut.
	limited := io.LimitReader(resp.Body, maxTargetListBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, 0, fmt.Errorf("fetch targets: %w", err)
	}
	if len(data) > maxTargetListBytes {
		return nil, final, fmt.Errorf("fetch targets: list exceeds %d bytes; refusing to scan a truncated list", maxTargetListBytes)
	}
	lines, err = scanLines(strings.NewReader(string(data)))
	return lines, final, err
}

// maxTargetRedirects matches the standard client's own limit.
const maxTargetRedirects = 10

// targetClient follows redirects only where the headers would not travel
// further than the URL they were configured for. The standard client strips
// Authorization and Cookie cross-host, but not a custom header such as
// X-Api-Key, and follows https to http after the plaintext warning was decided
// on the original URL alone.
// errRedirect is a redirect that was not followed: it will not be the next time.
var errRedirect = errors.New("redirect")

func targetClient(opts TargetOptions) *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxTargetRedirects {
				return fmt.Errorf("%w: stopped after %d", errRedirect, maxTargetRedirects)
			}
			first := via[0].URL
			if len(opts.Headers) > 0 && (req.URL.Host != first.Host || req.URL.Scheme != first.Scheme) {
				return fmt.Errorf("%w to %s refused: it would send the targets-header to another endpoint",
					errRedirect, opts.Redactor.Redact(req.URL.String()))
			}
			return nil
		},
	}
}

func scanLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// parseTargets normalizes and deduplicates hosts, returning what it could not
// make sense of.
func parseTargets(raw []string) (hosts, malformed []string) {
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		host, ok := normalizeTarget(entry)
		if !ok {
			malformed = append(malformed, entry)
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	return hosts, malformed
}

// normalizeTarget applies the enumeration normalization without the root
// filter: a supplied host is in scope by definition, and a verification list
// legitimately spans several apexes of one perimeter.
func normalizeTarget(value string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(value))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "*.")
	if h == "" || strings.ContainsAny(h, " \t/@") || strings.Contains(h, "..") {
		return "", false
	}
	// A port would make the run-level port selection ambiguous.
	if strings.Contains(h, ":") {
		return "", false
	}
	if !strings.Contains(h, ".") {
		return "", false
	}
	if hasNonASCII(h) {
		ascii, err := idna.ToASCII(h)
		if err != nil {
			return "", false
		}
		h = ascii
	}
	return h, true
}

// List is an Enumerator over a fixed host list. It replaces stage 1 rather
// than skipping it, so exclusions still run on its output.
type List struct {
	hosts []string
	log   *slog.Logger
}

// NewList builds the static enumerator.
func NewList(hosts []string, log *slog.Logger) (*List, error) {
	if log == nil {
		return nil, errors.New("targets: logger is required")
	}
	if len(hosts) == 0 {
		return nil, errors.New("targets: the list is empty")
	}
	return &List{hosts: hosts, log: log}, nil
}

// Name identifies the stage implementation.
func (l *List) Name() string { return "targets" }

// Enumerate returns the supplied hosts. No source is queried.
func (l *List) Enumerate(context.Context, string) (pipeline.Enumeration, error) {
	l.log.Info("targets supplied", "count", len(l.hosts))
	return pipeline.Enumeration{Hosts: l.hosts, Sources: []report.Source{}}, nil
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

func sample(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), "…")
}
