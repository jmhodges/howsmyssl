package main

import (
	"context"
	"encoding/json"
	"expvar"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"cloud.google.com/go/logging"

	topk "github.com/dgryski/go-topk"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/oauth2/google"
	"golang.org/x/oauth2/jwt"
)

type originAllower struct {
	ns       *expvar.Map
	hostname string
	gclog    logClient

	ama *atomic.Pointer[allowMaps]

	metricsMu          *sync.RWMutex
	topKAllDomains     *topk.Stream
	topKOfflistDomains *topk.Stream

	errLogger *slog.Logger
}

type logClient interface {
	Log(logging.Entry)
	Flush() error
}

func newOriginAllower(ama *atomic.Pointer[allowMaps], hostname string, gclog logClient, ns *expvar.Map, allowErrLogger *slog.Logger) *originAllower {
	metricsMu := &sync.RWMutex{}
	topKAllDomains := topk.New(100)
	topKOfflistDomains := topk.New(100)
	lifetime := new(expvar.Map).Init()
	ns.Set("lifetime", lifetime)
	lifetime.Set("top_all_domains", expvar.Func(func() any {
		metricsMu.RLock()
		defer metricsMu.RUnlock()
		return topKAllDomains.Keys()
	}))
	lifetime.Set("top_offlist_domains", expvar.Func(func() any {
		metricsMu.RLock()
		defer metricsMu.RUnlock()
		return topKOfflistDomains.Keys()
	}))

	oa := &originAllower{
		ama:                ama,
		ns:                 ns,
		hostname:           hostname,
		gclog:              gclog,
		metricsMu:          metricsMu,
		topKAllDomains:     topKAllDomains,
		topKOfflistDomains: topKOfflistDomains,
		errLogger:          allowErrLogger,
	}
	return oa
}

func (oa *originAllower) Allow(r *http.Request) (string, bool) {
	origin := r.Header.Get("Origin")
	referrer := r.Header.Get("Referer")

	apiKey := r.FormValue("key")
	userAgent := r.Header.Get("User-Agent")

	remoteIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		oa.errLogger.ErrorContext(r.Context(), "error splitting RemoteAddr as host:port", "RemoteAddr", r.RemoteAddr, "err", err)
		remoteIP = "0.0.0.0"
	}
	entry := &apiLogEntry{
		DetectedDomain:     "",
		DetectedFullDomain: "",
		Allowed:            false,
		APIKey:             loggableString(apiKey),
		Headers: headers{
			Origin:    loggableString(origin),
			Referrer:  loggableString(referrer),
			UserAgent: loggableString(userAgent),
		},
	}
	defer func() {
		go oa.countRequest(entry, loggableRequest(r), remoteIP)
	}()

	if origin == "" && referrer == "" {
		entry.Allowed = true
		return "", true
	}
	if origin != "" {
		etldplus1, fullDomain, ok := oa.checkDomain(r.Context(), origin)
		entry.DetectedDomain = etldplus1
		entry.DetectedFullDomain = fullDomain
		entry.Allowed = ok
		if !ok {
			entry.RejectionReason = rejectionConfig
		}
		return etldplus1, ok
	}
	if referrer != "" {
		etldplus1, fullDomain, ok := oa.checkDomain(r.Context(), referrer)
		entry.DetectedDomain = etldplus1
		entry.DetectedFullDomain = fullDomain
		entry.Allowed = ok
		if !ok {
			entry.RejectionReason = rejectionConfig
		}
		return etldplus1, ok
	}

	return "", false
}

// checkDomain checks if the detected domain from the request headers and
// whether domain is allowed to make requests against howsmyssl's API.
func (oa *originAllower) checkDomain(ctx context.Context, d string) (string, string, bool) {
	d = strings.ToLower(d)
	etldplus1, fullDomain, err := effectiveDomain(d)

	if err != nil {
		return "", "", false
	}
	am := oa.ama.Load()
	if am.AllowTheseDomains[fullDomain] {
		return etldplus1, fullDomain, true
	}

	if fullDomain != etldplus1 {
		dom := nextDomain(fullDomain)
		for {
			if am.AllowSubdomainsOn[dom] {
				return etldplus1, fullDomain, true
			}
			if dom == etldplus1 {
				break
			}
			dom = nextDomain(dom)
			if dom == "" {
				oa.errLogger.ErrorContext(ctx, "when fullDomain isn't eTLD+1, got an empty string domain. Bug?", "etldplus1", etldplus1, "fullDomain", fullDomain)
				break
			}
		}
	}

	dom := fullDomain
	for {
		if am.BlockedDomains[dom] {
			return etldplus1, fullDomain, false
		}
		if dom == etldplus1 {
			break
		}
		dom = nextDomain(dom)
		if dom == "" {
			oa.errLogger.ErrorContext(ctx, "when checking fullDomain, got an empty string domain. Bug?", "etldplus1", etldplus1, "fullDomain", fullDomain)
			break
		}
	}

	return etldplus1, fullDomain, true
}

func nextDomain(dom string) string {
	i := strings.Index(dom, ".")
	if i == -1 {
		return ""
	}
	ni := i + 1
	if ni == len(dom) {
		return ""
	}
	return dom[ni:]
}

func (oa *originAllower) countRequest(entry *apiLogEntry, r *http.Request, remoteIP string) {
	oa.gclog.Log(logging.Entry{
		Payload:     entry,
		HTTPRequest: &logging.HTTPRequest{Request: r, RemoteIP: remoteIP},
		Labels: map[string]string{
			"server_hostname": oa.hostname,
			"app":             "howsmyssl",
		},
	})

	if entry.DetectedDomain == "" {
		return
	}

	oa.metricsMu.Lock()
	defer oa.metricsMu.Unlock()
	oa.topKAllDomains.Insert(entry.DetectedDomain, 1)
	if !entry.Allowed {
		oa.topKOfflistDomains.Insert(entry.DetectedDomain, 1)
	}
}

// maxLoggedStringBytes is the most of any one string from a request that is
// sent to Cloud Logging. Cloud Logging refuses a log entry above 256 KB, and
// Go's HTTP servers take a megabyte of request line and headers, nearly all
// of which one header may fill. A log entry holds ten strings that come from
// the request, so at 4 KB each no request makes an entry of more than about
// 42 KB.
const maxLoggedStringBytes = 4 << 10

// isLoggableString reports whether s can be sent to Cloud Logging as it is.
func isLoggableString(s string) bool {
	return len(s) <= maxLoggedStringBytes && utf8.ValidString(s)
}

// loggableString returns s as it can be sent to Cloud Logging: cut at
// maxLoggedStringBytes, and with U+FFFD in place of bytes that aren't UTF-8.
// The Cloud Logging client can't send a log entry that holds such a byte.
func loggableString(s string) string {
	if isLoggableString(s) {
		return s
	}
	if len(s) > maxLoggedStringBytes {
		s = s[:maxLoggedStringBytes]
	}
	// That cut can fall inside a character, which leaves bytes for ToValidUTF8
	// to replace, and its replacements can make s too long again.
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) > maxLoggedStringBytes {
		end := maxLoggedStringBytes
		for !utf8.RuneStart(s[end]) {
			end--
		}
		s = s[:end]
	}
	return s
}

// loggedHeaders are the headers whose values the Cloud Logging client copies
// from a request into its log entry. It reads Traceparent as well, but takes
// from it only a trace and a span of a set length, in hexadecimal.
var loggedHeaders = []string{"User-Agent", "Referer", "X-Cloud-Trace-Context"}

// loggableRequest returns r as the Cloud Logging client can send it. The
// client puts a request's method, protocol, URL and loggedHeaders in the log
// entry at any length, and replaces bytes that aren't UTF-8 only in the URL,
// each with a U+FFFD that is three bytes long. An entry that holds a byte
// that isn't UTF-8 can't be sent, and one that is too large is refused.
// Worse, the client sends entries in batches, and one such entry fails its
// whole batch, so the entries of other clients' requests would be lost with
// it. So each of those strings is logged as loggableString returns it. r
// itself is not changed.
func loggableRequest(r *http.Request) *http.Request {
	loggedURL := r.URL.String()
	asItIs := isLoggableString(r.Method) && isLoggableString(r.Proto) && isLoggableString(loggedURL)
	for _, name := range loggedHeaders {
		asItIs = asItIs && isLoggableString(r.Header.Get(name))
	}
	if asItIs {
		return r
	}

	logged := r.Clone(r.Context())
	logged.Method = loggableString(r.Method)
	logged.Proto = loggableString(r.Proto)
	if !isLoggableString(loggedURL) {
		// What is left of a cut URL may not parse as one. An Opaque is
		// written out as it is.
		logged.URL = &url.URL{Opaque: loggableString(loggedURL)}
	}
	for _, name := range loggedHeaders {
		if v := r.Header.Get(name); !isLoggableString(v) {
			logged.Header.Set(name, loggableString(v))
		}
	}
	return logged
}

// maxDomainLength is the longest a domain name can be when written out, by
// RFC 1035's limit of 255 bytes on the wire. An IP address is shorter.
const maxDomainLength = 253

func effectiveDomain(str string) (string, string, error) {
	if str == "localhost" {
		return "localhost", "localhost", nil
	}
	u, err := url.Parse(str)
	if err != nil {
		return "", "", err
	}
	host := u.Host
	if host == "" {
		return "", "", fmt.Errorf("unparsable domain string %#v", str)
	}
	h2, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h2
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		// An IPv6 address with no port after it, as in "http://[::1]/".
		// SplitHostPort only takes the brackets off when there is a port.
		host = host[1 : len(host)-1]
	}
	if len(host) > maxDomainLength {
		return "", "", fmt.Errorf("host of %d bytes is too long to be a domain", len(host))
	}
	if ip, ok := canonicalIP(host); ok {
		return ip, ip, nil
	}
	if host == "localhost" {
		return "localhost", "localhost", nil
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return "", "", err
	}
	return d, host, nil
}

// canonicalIP returns the one spelling of an IP address that the allow and
// block lists are compared in, and false if s is not an IP address. An address
// can be written many ways, and browsers write an IPv4-mapped IPv6 address
// (http://[::ffff:192.0.2.1]/) as "::ffff:c000:201", so a list entry has to be
// compared to an origin in the same form or an IPv4 entry would miss its
// IPv6-mapped twin. An IPv4-mapped address becomes its IPv4 address and every
// other IPv6 address takes its compressed, lower case form. Addresses with a
// zone, like "fe80::1%eth0", are not treated as IP addresses, as before.
func canonicalIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

// allowListKey is the form a list entry is stored in: IP addresses in their
// canonicalIP form, and everything else as written.
func allowListKey(entry string) string {
	if ip, ok := canonicalIP(entry); ok {
		return ip
	}
	return entry
}

func loadAllowMaps(fp string) (*allowMaps, error) {
	f, err := os.Open(fp)
	if err != nil {
		return nil, fmt.Errorf("unable to open allowlists config file %#v: %s", fp, err)
	}
	defer f.Close()
	al := &allowLists{}
	err = json.NewDecoder(f).Decode(al)
	if err != nil {
		return nil, fmt.Errorf("unable to parse allowlists config file %#v: %s", fp, err)
	}

	am := &allowMaps{
		AllowTheseDomains: make(map[string]bool, len(al.AllowTheseDomains)),
		AllowSubdomainsOn: make(map[string]bool, len(al.AllowSubdomainsOn)),
		BlockedDomains:    make(map[string]bool, len(al.BlockedDomains)),
	}

	for _, dom := range al.AllowTheseDomains {
		am.AllowTheseDomains[allowListKey(dom)] = true
	}
	for _, dom := range al.AllowSubdomainsOn {
		am.AllowSubdomainsOn[allowListKey(dom)] = true
	}
	for _, dom := range al.BlockedDomains {
		am.BlockedDomains[allowListKey(dom)] = true
	}
	return am, nil
}

// allowReloadFailedLogMsg starts the line logged for every failed reload of the
// allowlists file. Log-based metrics and alerts outside of this repository
// match on this exact text, so changing it will silently break them.
const allowReloadFailedLogMsg = "unable to reload allowlists"

// allowReloadStats counts the reloads of the allowlists file. A failed reload
// keeps serving the previously loaded lists, so these are the only signs that
// the lists have gone stale.
type allowReloadStats struct {
	successes            *expvar.Int
	failures             *expvar.Int
	consecutiveFailures  *expvar.Int
	lastSuccessEpochSecs *expvar.Int
}

func newAllowReloadStats(outer *expvar.Map) *allowReloadStats {
	rs := &allowReloadStats{
		successes:            &expvar.Int{},
		failures:             &expvar.Int{},
		consecutiveFailures:  &expvar.Int{},
		lastSuccessEpochSecs: &expvar.Int{},
	}
	outer.Set("reload_successes", rs.successes)
	outer.Set("reload_failures", rs.failures)
	outer.Set("reload_consecutive_failures", rs.consecutiveFailures)
	outer.Set("reload_last_success_epoch_secs", rs.lastSuccessEpochSecs)
	return rs
}

func (rs *allowReloadStats) succeeded(now time.Time) {
	rs.successes.Add(1)
	rs.consecutiveFailures.Set(0)
	rs.lastSuccessEpochSecs.Set(now.Unix())
}

func (rs *allowReloadStats) failed() {
	rs.failures.Add(1)
	rs.consecutiveFailures.Add(1)
}

func reloadAllowMapsForever(allowListsFile string, ama *atomic.Pointer[allowMaps], tick *time.Ticker, stats *allowReloadStats) {
	for range tick.C {
		reloadAllowMaps(allowListsFile, ama, stats)
	}
}

// reloadAllowMaps loads the allowlists file and stores the result in ama. If
// the load fails, the error is logged and counted in stats, and the previously
// stored allowMaps is left in place.
func reloadAllowMaps(allowListsFile string, ama *atomic.Pointer[allowMaps], stats *allowReloadStats) {
	am, err := loadAllowMaps(allowListsFile)
	if err != nil {
		stats.failed()
		log.Printf("%s at %#v, keeping the previously loaded ones: %s", allowReloadFailedLogMsg, allowListsFile, err)
		return
	}
	ama.Store(am)
	stats.succeeded(time.Now())
}

type rejectionReason string

const rejectionConfig = rejectionReason("config")

type apiLogEntry struct {
	DetectedDomain     string          `json:"detected_domain"`
	DetectedFullDomain string          `json:"detected_full_domain"`
	Allowed            bool            `json:"allowed"`
	APIKey             string          `json:"api_key"`
	RejectionReason    rejectionReason `json:"rejection_reason"`
	Headers            headers         `json:"headers"`
}

type headers struct {
	Origin    string `json:"origin"`
	Referrer  string `json:"referrer"`
	UserAgent string `json:"user_agent"`
}

func loadGoogleServiceAccount(fp string) *googleConfig {
	bs, err := os.ReadFile(fp)
	if err != nil {
		log.Fatalf("unable to read Google service account config %#v: %s", fp, err)
	}
	c := &googleConfig{}
	err = json.Unmarshal(bs, c)
	if err != nil {
		log.Fatalf("unable to parse project ID from Google service account config %#v: %s", fp, err)
	}
	if c.ProjectID == "" {
		log.Fatalf("blank project ID in Google service account config %#v: %s", fp, err)
	}
	jwtConf, err := google.JWTConfigFromJSON(bs, logging.WriteScope)
	if err != nil {
		log.Fatalf("unable to parse Google service account config %#v: %s", fp, err)
	}
	c.conf = jwtConf
	return c
}

type googleConfig struct {
	ProjectID string `json:"project_id"`

	conf *jwt.Config
}

var _ logClient = nullLogClient{}

type nullLogClient struct{}

func (n nullLogClient) Log(e logging.Entry) {
}

func (n nullLogClient) Flush() error {
	return nil
}

type allowLists struct {
	AllowTheseDomains []string `json:"allow_these_domains"`
	AllowSubdomainsOn []string `json:"allow_subdomains_on"`
	BlockedDomains    []string `json:"blocked_domains"`
}

type allowMaps struct {
	AllowTheseDomains map[string]bool
	AllowSubdomainsOn map[string]bool
	BlockedDomains    map[string]bool
}
