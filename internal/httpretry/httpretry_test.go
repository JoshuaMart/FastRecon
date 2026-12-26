package httpretry

import (
	"net/http"
	"testing"
	"time"
)

func TestRetryable(t *testing.T) {
	for _, tc := range []struct {
		status int
		kind   string
		want   bool
	}{
		{http.StatusTooManyRequests, "application/json", true},
		{http.StatusInternalServerError, "application/json", true},
		{http.StatusBadGateway, "text/html", true},
		{http.StatusNotFound, "text/plain; charset=utf-8", true}, // Traefik
		{http.StatusNotFound, "text/html", true},                 // nginx
		{http.StatusNotFound, "", true},
		{http.StatusNotFound, "application/json; charset=utf-8", false},
		{http.StatusNotFound, "application/problem+json", false},
		{http.StatusUnauthorized, "text/plain", false},
		{http.StatusConflict, "text/plain", false},
		{http.StatusFound, "text/html", false},
	} {
		resp := &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.kind}}}
		if got := Retryable(resp); got != tc.want {
			t.Errorf("%d %q: %v, want %v", tc.status, tc.kind, got, tc.want)
		}
	}
}

func TestParseRetryAfter(t *testing.T) {
	if got := parseRetryAfter("12"); got != 12*time.Second {
		t.Errorf("seconds form = %s, want 12s", got)
	}
	future := time.Now().Add(20 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(future); got <= 0 || got > 21*time.Second {
		t.Errorf("date form = %s, want roughly 20s", got)
	}
	for _, in := range []string{"", "soon", "-5", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)} {
		if got := parseRetryAfter(in); got != 0 {
			t.Errorf("parseRetryAfter(%q) = %s, want 0", in, got)
		}
	}
}

func TestBackoffIsCapped(t *testing.T) {
	// The shift overflows int64 past ~35 attempts; a negative duration then
	// panics the jitter, crashing the process after the report was produced.
	for _, attempt := range []int{1, 2, 16, 20, 35, 64, 1000} {
		got := Backoff(attempt, 0)
		if got <= 0 || got > maxBackoff {
			t.Errorf("Backoff(%d) = %s, want a positive wait within %s", attempt, got, maxBackoff)
		}
	}
	if got := Backoff(1, time.Hour); got != maxBackoff {
		t.Errorf("a huge Retry-After gave %s, want it capped at %s", got, maxBackoff)
	}
}
