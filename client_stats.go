package main

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// clientStats counts the TLS features that clients offer, summed over every
// report built in a window of time, and writes the sums out as log lines when
// the window ends. It is how we learn what cipher suites, groups, signature
// schemes and versions are in use without keeping anything about any one
// client.
//
// The rules it keeps, each of which client_stats_test.go checks:
//
//   - A line holds a feature, how many reports offered it, and the window.
//     Nothing in a line comes from one request: no address, no header, and
//     never the list of what one client offered.
//   - The names in the lines come only from our own tables (allCipherSuites,
//     allNamedGroups and so on). Nothing a client sent is written as text.
//   - An id our tables don't name (a GREASE value, or one a client made up)
//     is counted in a single "other" line per kind. A client can't make the
//     output or the memory grow by inventing ids.
//
// A nil *clientStats counts nothing, which is what the server runs with unless
// -clientStatsInterval is set.
type clientStats struct {
	logger *slog.Logger

	suites     *idTable
	groups     *idTable
	sigSchemes *idTable
	offered    *idTable // versions in the supported_versions extension
	negotiated *idTable // the version the connection ended up using

	// scratch holds the []uint64 that observe uses to count an id once per
	// report, however many times a client repeated it.
	scratch sync.Pool

	// mu is held for reading by observe and for writing by flush, so that a
	// report is never split across two windows.
	mu     sync.RWMutex
	win    *statsWindow
	start  time.Time
	closed bool
}

// The kinds of line that clientStats writes.
const (
	statKindCipherSuite       = "cipher_suite"
	statKindGroup             = "group"
	statKindSignatureScheme   = "signature_scheme"
	statKindOfferedVersion    = "offered_version"
	statKindNegotiatedVersion = "negotiated_version"
	statKindRating            = "rating"
	statKindPostQuantum       = "post_quantum"
	statKindSessionTickets    = "session_tickets"
	statKindCompression       = "compression"
	statKindTotal             = "total"

	// statOtherName is the name on the one line per kind that sums every id
	// our tables don't name.
	statOtherName = "other"
)

// statRatings are the ratings counted, in the order of their counters. A
// rating that isn't one of these is counted as statOtherName.
var statRatings = [...]rating{okay, improvable, bad}

// idTable maps the 16-bit ids of one kind of TLS feature to a small, fixed
// set of counter slots: slot 0 for every id that names doesn't hold, and one
// slot for each id it does.
type idTable struct {
	kind  string
	slot  [1 << 16]uint16
	ids   []uint16 // ids[slot] for slot >= 1; ids[0] is unused
	names []string // names[slot]; names[0] is statOtherName
}

func newIDTable(kind string, names ...map[uint16]string) *idTable {
	t := &idTable{kind: kind, ids: []uint16{0}, names: []string{statOtherName}}
	var ids []uint16
	merged := make(map[uint16]string)
	for _, m := range names {
		for id, name := range m {
			if _, dup := merged[id]; dup {
				continue
			}
			merged[id] = name
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		t.slot[id] = uint16(len(t.ids))
		t.ids = append(t.ids, id)
		t.names = append(t.names, merged[id])
	}
	return t
}

// statsWindow is the counts of one window.
type statsWindow struct {
	total          atomic.Uint64
	suites         []atomic.Uint64
	groups         []atomic.Uint64
	sigSchemes     []atomic.Uint64
	offered        []atomic.Uint64
	negotiated     []atomic.Uint64
	ratings        [len(statRatings) + 1]atomic.Uint64 // the last is "other"
	postQuantum    atomic.Uint64
	sessionTickets atomic.Uint64
	compression    atomic.Uint64
}

func newClientStats(logger *slog.Logger) *clientStats {
	cs := &clientStats{
		logger:     logger,
		suites:     newIDTable(statKindCipherSuite, allCipherSuites, weirdNSSSuites),
		groups:     newIDTable(statKindGroup, allNamedGroups),
		sigSchemes: newIDTable(statKindSignatureScheme, allSignatureSchemes),
		offered:    newIDTable(statKindOfferedVersion, actualSupportedVersions),
		negotiated: newIDTable(statKindNegotiatedVersion, actualSupportedVersions),
		start:      time.Now(),
	}
	words := 0
	for _, t := range []*idTable{cs.suites, cs.groups, cs.sigSchemes, cs.offered, cs.negotiated} {
		words = max(words, (len(t.ids)+63)/64)
	}
	cs.scratch.New = func() any {
		s := make([]uint64, words)
		return &s
	}
	cs.win = cs.newWindow()
	return cs
}

func (cs *clientStats) newWindow() *statsWindow {
	return &statsWindow{
		suites:     make([]atomic.Uint64, len(cs.suites.ids)),
		groups:     make([]atomic.Uint64, len(cs.groups.ids)),
		sigSchemes: make([]atomic.Uint64, len(cs.sigSchemes.ids)),
		offered:    make([]atomic.Uint64, len(cs.offered.ids)),
		negotiated: make([]atomic.Uint64, len(cs.negotiated.ids)),
	}
}

// observe counts one report: the client's offers as st holds them, and the
// rating we gave it. It is one count per report built, so a client that asks
// twice is counted twice.
//
// Each feature is counted at most once per report, however often the client
// listed it, so a feature's count is never above the window's total. The
// "other" count of a kind is the number of reports with at least one id of
// that kind that our tables don't name.
func (cs *clientStats) observe(st tls.ConnectionState, r rating) {
	if cs == nil {
		return
	}
	seenp := cs.scratch.Get().(*[]uint64)
	defer cs.scratch.Put(seenp)
	seen := *seenp

	cs.mu.RLock()
	defer cs.mu.RUnlock()
	if cs.closed {
		return
	}
	w := cs.win
	w.total.Add(1)

	countIDs(cs.suites, w.suites, seen, st.ClientCipherSuites)
	countIDs(cs.groups, w.groups, seen, st.SupportedCurves)
	countIDs(cs.sigSchemes, w.sigSchemes, seen, st.SupportedSignatureAlgorithms)
	countIDs(cs.offered, w.offered, seen, st.SupportedVersions)
	w.negotiated[cs.negotiated.slot[st.Version]].Add(1)

	ri := slices.Index(statRatings[:], r)
	if ri == -1 {
		ri = len(statRatings)
	}
	w.ratings[ri].Add(1)

	if slices.ContainsFunc(st.SupportedCurves, func(g tls.CurveID) bool { return postQuantumGroups[uint16(g)] }) {
		w.postQuantum.Add(1)
	}
	if st.SessionTicketsSupported {
		w.sessionTickets.Add(1)
	}
	if slices.ContainsFunc(st.CompressionMethods, func(cm uint8) bool { return cm != 0 }) {
		w.compression.Add(1)
	}
}

// countIDs adds one to the counter of each distinct slot that ids land in.
func countIDs[T ~uint16](t *idTable, counts []atomic.Uint64, seen []uint64, ids []T) {
	clear(seen)
	for _, v := range ids {
		slot := t.slot[uint16(v)]
		word, bit := slot/64, uint64(1)<<(slot%64)
		if seen[word]&bit != 0 {
			continue
		}
		seen[word] |= bit
		counts[slot].Add(1)
	}
}

// run writes the counts out each time tick fires, until ctx is done.
func (cs *clientStats) run(ctx context.Context, tick <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			cs.flush()
		}
	}
}

// flush writes the lines of the window so far and starts the next one. The
// lines are a totals line, then for each kind one line per feature that at
// least one report had, in id order, the "other" line first.
func (cs *clientStats) flush() {
	if cs == nil {
		return
	}
	now := time.Now()
	cs.mu.Lock()
	if cs.closed {
		cs.mu.Unlock()
		return
	}
	w, start := cs.win, cs.start
	cs.win, cs.start = cs.newWindow(), now
	cs.mu.Unlock()

	total := w.total.Load()
	window := now.Sub(start).Round(time.Millisecond)
	line := func(kind, id, name string, count uint64) {
		cs.logger.Info("client stats", "kind", kind, "id", id, "name", name, "count", count, "total", total, "window", window)
	}

	line(statKindTotal, "", statKindTotal, total)
	for _, tc := range []struct {
		t      *idTable
		counts []atomic.Uint64
	}{
		{cs.suites, w.suites},
		{cs.groups, w.groups},
		{cs.sigSchemes, w.sigSchemes},
		{cs.offered, w.offered},
		{cs.negotiated, w.negotiated},
	} {
		for slot := range tc.counts {
			count := tc.counts[slot].Load()
			if count == 0 {
				continue
			}
			id := ""
			if slot != 0 {
				id = fmt.Sprintf("%#04x", tc.t.ids[slot])
			}
			line(tc.t.kind, id, tc.t.names[slot], count)
		}
	}
	for i := range w.ratings {
		count := w.ratings[i].Load()
		if count == 0 {
			continue
		}
		name := statOtherName
		if i < len(statRatings) {
			name = string(statRatings[i])
		}
		line(statKindRating, "", name, count)
	}
	for _, yn := range []struct {
		kind  string
		count *atomic.Uint64
	}{
		{statKindPostQuantum, &w.postQuantum},
		{statKindSessionTickets, &w.sessionTickets},
		{statKindCompression, &w.compression},
	} {
		if count := yn.count.Load(); count != 0 {
			line(yn.kind, "", "yes", count)
		}
	}
}

// close writes the last, partial window and stops the counting, for use at
// shutdown.
func (cs *clientStats) close() {
	if cs == nil {
		return
	}
	cs.flush()
	cs.mu.Lock()
	cs.closed = true
	cs.mu.Unlock()
}
