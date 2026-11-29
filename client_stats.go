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
// schemes and versions are in use.
//
// The rules it keeps, each of which client_stats_test.go checks:
//
//   - A line holds a feature, how many reports offered it, and the window.
//     Nothing in a line is text from a request: no address and no header.
//   - The names in the lines come only from our own tables (allCipherSuites,
//     allNamedGroups and so on). Nothing a client sent is written as text.
//   - An id our tables don't name (a GREASE value, or one a client made up)
//     is counted in a single "other" line per kind. A client can't make the
//     output or the memory grow by inventing ids.
//   - No window is written with fewer than statsWindowFloor reports in it,
//     no line for a feature that fewer than statsCountFloor of the window's
//     reports offered, and every number written is rounded to a multiple of
//     statsCountFloor. See those constants for what that does and doesn't
//     keep from a reader.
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

// The floors on what clientStats writes. They are constants, not flags, so
// that what is said here holds wherever the counting is on.
//
// The lines are sums, and a sum over few reports is close to a list of what
// those few clients offered: a window of one report would be that client's
// whole offer, and a count of 1 marks what only one client sent. So:
//
//   - A window is written only once it holds statsWindowFloor reports. Until
//     then it goes on counting through the ends of intervals, and whatever is
//     left under the floor at shutdown is dropped, unwritten.
//   - A feature gets a line only if at least statsCountFloor of the window's
//     reports offered it. A missing line says only "fewer than that".
//   - Every count and total written is rounded to the nearest multiple of
//     statsCountFloor, so that taking one line from another, or from the
//     total, never gives an exact small number of reports.
//
// What the floors can't do:
//
//   - They count reports, not clients. One client that asks statsWindowFloor
//     times in a window that is otherwise quiet fills it alone, and the lines
//     are then what that client offered.
//   - Someone who already knows what the other clients of a window offered
//     (the request lines in the same output give each one's user agent) can
//     sometimes take them away and see what is left. The rounding hides a
//     lone client from that most of the time, not always.
//   - A line whose count is the whole total says that every client of that
//     window offered the feature.
const (
	statsWindowFloor = 100
	statsCountFloor  = 10
)

// minClientStatsInterval is the shortest -clientStatsInterval the server
// starts with. A window writes at most one line per feature our tables name,
// so this bounds the lines written per minute.
const minClientStatsInterval = time.Minute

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

// startClientStats returns the counter that the server runs with for the
// given -clientStatsInterval, already writing a window to logger each interval
// until ctx is done. For an interval of zero the counter is nil: nothing is
// counted and nothing is started. Any other interval under
// minClientStatsInterval, a negative one too, is an error.
func startClientStats(ctx context.Context, interval time.Duration, logger *slog.Logger) (*clientStats, error) {
	if interval == 0 {
		return nil, nil
	}
	if interval < minClientStatsInterval {
		return nil, fmt.Errorf("clientStatsInterval must be 0 (off) or at least %s, but was %s", minClientStatsInterval, interval)
	}
	cs := newClientStats(logger)
	go cs.run(ctx, time.Tick(interval))
	return cs, nil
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

// run ends an interval each time tick fires, until ctx is done.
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

// roundStat rounds a count to the nearest multiple of statsCountFloor.
func roundStat(n uint64) uint64 {
	return (n + statsCountFloor/2) / statsCountFloor * statsCountFloor
}

// flush is called at the end of each interval. If the window so far holds at
// least statsWindowFloor reports, it writes the window's lines and starts the
// next window. If not, it writes nothing and the window goes on counting.
//
// The lines are a totals line, then for each kind one line per feature that
// at least statsCountFloor reports had, in id order, the "other" line first.
// Every count is rounded by roundStat.
func (cs *clientStats) flush() {
	cs.write(false)
}

// close is for shutdown: it writes the last window if that holds at least
// statsWindowFloor reports, drops it if not, and stops the counting.
func (cs *clientStats) close() {
	cs.write(true)
}

func (cs *clientStats) write(last bool) {
	if cs == nil {
		return
	}
	now := time.Now()
	cs.mu.Lock()
	if cs.closed {
		cs.mu.Unlock()
		return
	}
	cs.closed = last
	w, start := cs.win, cs.start
	// observe holds mu for reading while it counts, so the window is whole
	// and still here.
	exact := w.total.Load()
	if exact < statsWindowFloor {
		cs.mu.Unlock()
		return
	}
	cs.win, cs.start = cs.newWindow(), now
	cs.mu.Unlock()

	total := roundStat(exact)
	window := now.Sub(start).Round(time.Millisecond)
	line := func(kind, id, name string, count uint64) {
		if count < statsCountFloor {
			return
		}
		cs.logger.Info("client stats", "kind", kind, "id", id, "name", name, "count", roundStat(count), "total", total, "window", window)
	}

	line(statKindTotal, "", statKindTotal, exact)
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
			id := ""
			if slot != 0 {
				id = fmt.Sprintf("%#04x", tc.t.ids[slot])
			}
			line(tc.t.kind, id, tc.t.names[slot], tc.counts[slot].Load())
		}
	}
	for i := range w.ratings {
		name := statOtherName
		if i < len(statRatings) {
			name = string(statRatings[i])
		}
		line(statKindRating, "", name, w.ratings[i].Load())
	}
	for _, yn := range []struct {
		kind  string
		count *atomic.Uint64
	}{
		{statKindPostQuantum, &w.postQuantum},
		{statKindSessionTickets, &w.sessionTickets},
		{statKindCompression, &w.compression},
	} {
		line(yn.kind, "", "yes", yn.count.Load())
	}
}
