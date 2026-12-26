package portscan

import (
	"context"
	"fmt"
	"slices"

	"github.com/JoshuaMart/FastRecon/internal/ratelimit"
	"github.com/JoshuaMart/FastRecon/internal/report"
)

// firstPassChunk bounds how many addresses go through both passes together. A
// deadline then leaves hosts untouched, rather than every host tried on one
// port. Large enough for the port-major order to keep probes of one address
// apart.
const firstPassChunk = 2000

// sweep scans addresses on the whole selection, in two passes when
// --first-ports is set: the ports most hosts answer on, once, then the others
// on the addresses that were not silent. The warning counts those that were.
//
// A silent port costs every retry of a full dial timeout. On a perimeter where
// most addresses drop everything, that is nearly all the time the stage has.
func (s *Scanner) sweep(ctx context.Context, addresses []string, limiter *ratelimit.Limiter) (scanResult, string, error) {
	first, rest, err := s.split()
	if err != nil {
		return scanResult{}, "", err
	}
	// Nothing to try first, or nothing to spare.
	if len(first) == 0 || len(rest) == 0 {
		found, err := s.scan(ctx, addresses, s.ports, limiter)
		return found, "", err
	}

	out := scanResult{open: map[string][]int{}, tally: map[string]*report.Scan{}}
	silent := 0
	for chunk := range slices.Chunk(addresses, firstPassChunk) {
		found, err := s.scan(ctx, chunk, portSpec{List: joinPorts(first), Once: true}, limiter)
		if err != nil {
			return out, "", err
		}
		out.add(found)
		// Cut short, the pass did not hear the addresses out.
		if ctx.Err() != nil {
			break
		}

		answering := make([]string, 0, len(chunk))
		for _, addr := range chunk {
			if isSilent(found.tally[addr]) {
				silent++
				continue
			}
			answering = append(answering, addr)
		}
		if len(answering) == 0 {
			continue
		}
		found, err = s.scan(ctx, answering, portSpec{List: joinPorts(rest)}, limiter)
		if err != nil {
			return out, "", err
		}
		out.add(found)
		if ctx.Err() != nil {
			break
		}
	}
	if silent == 0 {
		return out, "", nil
	}
	return out, fmt.Sprintf("%d of %d address(es) did not answer on ports %s and were not scanned for the others",
		silent, len(addresses), joinPorts(first)), nil
}

// split separates the selection into the ports tried first and the others. A
// first port outside the selection is not scanned: --ports decides what is.
func (s *Scanner) split() (first, rest []int, err error) {
	if s.opts.FirstPorts == "" {
		return nil, nil, nil
	}
	wanted, err := expandExpression(s.opts.FirstPorts)
	if err != nil {
		return nil, nil, fmt.Errorf("first-%w", err)
	}
	selection, err := s.expand(s.ports)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range selection {
		if _, ok := slices.BinarySearch(wanted, p); ok {
			first = append(first, p)
		} else {
			rest = append(rest, p)
		}
	}
	return first, rest, nil
}

// isSilent reports whether every probe of an address timed out. A refusal is
// an answer: the host is there. A probe that never left (a local limit, no
// route) says nothing of it, so it does not spare the address either.
func isSilent(t *report.Scan) bool {
	return t != nil && t.Scanned > 0 && t.Filtered == t.Scanned
}

// add folds one pass into the run's result.
func (r scanResult) add(pass scanResult) {
	merge(r.open, pass.open)
	mergeTally(r.tally, pass.tally)
}
