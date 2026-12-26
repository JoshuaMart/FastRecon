// Package httpretry says when an HTTP call is worth making again, and after how
// long. The report's delivery and the fetch of a target list share it: both
// talk to a service that may be restarting.
package httpretry

import (
	"context"
	"math/rand/v2"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// maxBackoff caps the exponential wait so a long retry chain cannot
	// outlive the deadline it is running under.
	maxBackoff = 30 * time.Second
	// maxShift is the largest exponent worth computing; beyond it the cap
	// applies and the shift would overflow.
	maxShift = 16
)

// Retryable reports whether the answer means "not now" rather than "not like
// this": a 429, a 5xx, or a 404 that does not come from the application.
//
// A reverse proxy answers 404 for a service it does not route yet, which is
// what a restart looks like from outside (Traefik waits for the container to be
// healthy). It answers in text or HTML; an application that knows the resource
// is missing says so in JSON, and will say it again.
func Retryable(resp *http.Response) bool {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
		return true
	case resp.StatusCode == http.StatusNotFound:
		kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		return kind != "application/json" && !strings.HasSuffix(kind, "+json")
	}
	return false
}

// After is the wait the server asked for, zero when it did not.
func After(resp *http.Response) time.Duration {
	return parseRetryAfter(resp.Header.Get("Retry-After"))
}

// Backoff grows exponentially with jitter, but honours a server-requested
// wait when there is one: the endpoint knows better than the schedule.
func Backoff(attempt int, requested time.Duration) time.Duration {
	if requested > 0 {
		return min(requested, maxBackoff)
	}
	// The shift overflows int64 past ~35 attempts, and a negative duration
	// then panics the jitter. The cap is reached long before that anyway.
	wait := maxBackoff
	if attempt <= maxShift {
		wait = min(time.Second<<(attempt-1), maxBackoff)
	}
	// Jitter keeps several jobs retrying in lockstep from synchronising.
	return wait/2 + time.Duration(rand.Int64N(int64(wait/2)+1))
}

// parseRetryAfter reads the header in both of its forms: seconds, or a date.
func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	if when, err := http.ParseTime(value); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

// Sleep waits, and reports false when ctx ended first.
func Sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
