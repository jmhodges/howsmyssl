package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	tls "github.com/jmhodges/howsmyssl/tls1274"
)

type rating string

const (
	okay       rating = "Probably Okay"
	improvable rating = "Improvable"
	bad        rating = "Bad"
)

// Rating cutovers. 10:00 America/Los_Angeles on the given dates, encoded
// as UTC instants so we don't depend on time/tzdata. June 14 falls in
// PDT (UTC-7); December 14 falls in PST (UTC-8).
var (
	tls12ImprovableCutover = time.Date(2026, 6, 14, 17, 0, 0, 0, time.UTC)
	tls12BadCutover        = time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
	noPQImprovableCutover  = time.Date(2026, 6, 14, 17, 0, 0, 0, time.UTC)
	noPQBadCutover         = time.Date(2026, 12, 14, 18, 0, 0, 0, time.UTC)
)

type clientInfo struct {
	GivenCipherSuites              []string            `json:"given_cipher_suites"`
	GivenCipherSuiteDetails        []cipherSuiteDetail `json:"given_cipher_suite_details"`
	GivenNamedGroups               []string            `json:"given_named_groups"`
	GivenSignatureAlgorithms       []string            `json:"given_signature_algorithms"`
	PostQuantumKeyAgreement        bool                `json:"post_quantum_key_agreement"`
	EphemeralKeysSupported         bool                `json:"ephemeral_keys_supported"`             // good if true
	SessionTicketsSupported        bool                `json:"session_ticket_supported"`             // good if true
	TLSCompressionSupported        bool                `json:"tls_compression_supported"`            // bad if true
	UnknownCipherSuiteSupported    bool                `json:"unknown_cipher_suite_supported"`       // bad if true
	BEASTVuln                      bool                `json:"beast_vuln"`                           // bad if true
	AbleToDetectNMinusOneSplitting bool                `json:"able_to_detect_n_minus_one_splitting"` // neutral
	InsecureCipherSuites           map[string][]string `json:"insecure_cipher_suites"`
	TLSVersion                     string              `json:"tls_version"`
	Rating                         rating              `json:"rating"`
	TLS12ImprovableCutoverPassed   bool                `json:"-"`
	TLS12BadCutoverPassed          bool                `json:"-"`
	NoPQImprovableCutoverPassed    bool                `json:"-"`
	NoPQBadCutoverPassed           bool                `json:"-"`
}

// cipherSuiteDetail is one entry of GivenCipherSuites with the marks
// howsmyssl gives it. The marks only report what the rating already used:
// they never change it.
type cipherSuiteDetail struct {
	Name string `json:"name"`
	// ForwardSecret is true for the suites that make EphemeralKeysSupported
	// true: the ones with an ephemeral key exchange in their name, and the
	// TLS 1.3 ones when the client can finish a TLS 1.3 handshake.
	ForwardSecret bool `json:"forward_secret"`
	// Weak is true when the suite is a key of InsecureCipherSuites, and
	// WeakReasons is its value there, with each reason listed once.
	Weak        bool     `json:"weak"`
	WeakReasons []string `json:"weak_reasons"`
}

// maxGivenCipherSuiteDetails is the most entries GivenCipherSuiteDetails
// has. A cipher suite list can hold over 32,000 suites, far more than any
// client has reason to send, and an entry here is several times the size of
// a name in GivenCipherSuites, so the details stop where no known client's
// list reaches. GivenCipherSuites still names every suite.
const maxGivenCipherSuiteDetails = 128

// GivenCipherSuitesWithoutDetails returns the entries of GivenCipherSuites
// that come after the last one with an entry in GivenCipherSuiteDetails. It
// is empty unless the client listed more than maxGivenCipherSuiteDetails
// suites. The page lists these without marks.
func (d *clientInfo) GivenCipherSuitesWithoutDetails() []string {
	return d.GivenCipherSuites[min(len(d.GivenCipherSuiteDetails), len(d.GivenCipherSuites)):]
}

// eachOnce returns the strings of list in the order they first appear there,
// each of them once.
func eachOnce(list []string) []string {
	once := []string{}
	for _, s := range list {
		if !slices.Contains(once, s) {
			once = append(once, s)
		}
	}
	return once
}

const (
	versionTLS13Draft18 = 0x7f00 | 18
	versionTLS13Draft21 = 0x7f00 | 21
	versionTLS13Draft22 = 0x7f00 | 22
	versionTLS13Draft23 = 0x7f00 | 23
	versionTLS13Draft24 = 0x7f00 | 24
	versionTLS13Draft25 = 0x7f00 | 25
	versionTLS13Draft26 = 0x7f00 | 26
	versionTLS13Draft27 = 0x7f00 | 27
	versionTLS13Draft28 = 0x7f00 | 28
	versionTLS13Draft29 = 0x7f00 | 29
	versionTLS13Draft30 = 0x7f00 | 30
	versionTLS13Draft31 = 0x7f00 | 31
	versionTLS13Draft32 = 0x7f00 | 32
	versionTLS13Draft33 = 0x7f00 | 33
)

var actualSupportedVersions = map[uint16]string{
	tls.VersionSSL30:    "SSL 3.0",
	tls.VersionTLS10:    "TLS 1.0",
	tls.VersionTLS11:    "TLS 1.1",
	tls.VersionTLS12:    "TLS 1.2",
	tls.VersionTLS13:    "TLS 1.3",
	versionTLS13Draft18: "TLS 1.3",
	versionTLS13Draft21: "TLS 1.3",
	versionTLS13Draft22: "TLS 1.3",
	versionTLS13Draft23: "TLS 1.3",
	versionTLS13Draft24: "TLS 1.3",
	versionTLS13Draft25: "TLS 1.3",
	versionTLS13Draft26: "TLS 1.3",
	versionTLS13Draft27: "TLS 1.3",
	versionTLS13Draft28: "TLS 1.3",
	versionTLS13Draft29: "TLS 1.3",
	versionTLS13Draft30: "TLS 1.3",
	versionTLS13Draft31: "TLS 1.3",
	versionTLS13Draft32: "TLS 1.3",
	versionTLS13Draft33: "TLS 1.3",
}

func pullClientInfo(c *tls.Conn, now time.Time) *clientInfo {
	d := &clientInfo{
		GivenCipherSuiteDetails: []cipherSuiteDetail{},
		InsecureCipherSuites:    make(map[string][]string),
	}

	st := c.ConnectionState()
	if !st.HandshakeComplete {
		panic("given a TLS conn that has not completed its handshake")
	}
	var sweet32Seen []string
	for _, ci := range st.ClientCipherSuites {
		s, found := allCipherSuites[ci]
		forwardSecret := false
		if found {
			if strings.Contains(s, "DHE_") {
				d.EphemeralKeysSupported = true
				forwardSecret = true
			}
			if cbcSuites[ci] && st.Version <= tls.VersionTLS10 {
				d.BEASTVuln = !st.NMinusOneRecordSplittingDetected
				d.AbleToDetectNMinusOneSplitting = st.AbleToDetectNMinusOneSplitting
			}
			if fewBitCipherSuites[s] {
				d.InsecureCipherSuites[s] = append(d.InsecureCipherSuites[s], fewBitReason)
			}
			if nullCipherSuites[s] {
				d.InsecureCipherSuites[s] = append(d.InsecureCipherSuites[s], nullReason)
			}
			if nullAuthCipherSuites[s] {
				d.InsecureCipherSuites[s] = append(d.InsecureCipherSuites[s], nullAuthReason)
			}
			if rc4CipherSuites[s] {
				d.InsecureCipherSuites[s] = append(d.InsecureCipherSuites[s], rc4Reason)
			}
			if sweet32CipherSuites[s] {
				sweet32Seen = append(sweet32Seen, s)
			} else if len(sweet32Seen) != 0 && !metaCipherSuites[ci] && !tls13Suites[ci] {
				for _, seen := range sweet32Seen {
					d.InsecureCipherSuites[seen] = append(d.InsecureCipherSuites[seen], sweet32Reason)
				}
				sweet32Seen = []string{}
			}
		} else {
			w, found := weirdNSSSuites[ci]
			if !found {
				d.UnknownCipherSuiteSupported = true
				s = fmt.Sprintf("Some unknown cipher suite: %#04x", ci)
			} else {
				s = w
				d.InsecureCipherSuites[s] = append(d.InsecureCipherSuites[s], weirdNSSReason)
			}
		}
		d.GivenCipherSuites = append(d.GivenCipherSuites, s)
		if len(d.GivenCipherSuiteDetails) < maxGivenCipherSuiteDetails {
			d.GivenCipherSuiteDetails = append(d.GivenCipherSuiteDetails, cipherSuiteDetail{Name: s, ForwardSecret: forwardSecret})
		}
	}
	// TLS 1.3 cipher suite names carry no key exchange, so the "DHE_" check
	// above never matches them. Every TLS 1.3 handshake a client can get
	// from a server it has no pre-shared key with is (EC)DHE.
	if offersTLS13Handshake(st.ClientCipherSuites, st.SupportedVersions) {
		d.EphemeralKeysSupported = true
		for i, ci := range st.ClientCipherSuites {
			if tls13Suites[ci] {
				if i >= len(d.GivenCipherSuiteDetails) {
					// Past the last entry: see maxGivenCipherSuiteDetails.
					break
				}
				d.GivenCipherSuiteDetails[i].ForwardSecret = true
			}
		}
	}
	// The weak marks are filled in after the loop because the Sweet32 reason
	// depends on the suites that come after a 3DES one.
	// A suite the client lists more than once gets the same entry each time,
	// with each of its reasons listed once.
	reasonsOnce := make(map[string][]string)
	for i := range d.GivenCipherSuiteDetails {
		detail := &d.GivenCipherSuiteDetails[i]
		reasons, weak := d.InsecureCipherSuites[detail.Name]
		detail.Weak = weak
		once, found := reasonsOnce[detail.Name]
		if !found {
			once = eachOnce(reasons)
			reasonsOnce[detail.Name] = once
		}
		detail.WeakReasons = append([]string{}, once...)
	}
	d.PostQuantumKeyAgreement = false
	d.GivenNamedGroups = []string{}
	for _, gid := range st.SupportedCurves {
		id := uint16(gid)
		name, found := allNamedGroups[id]
		if !found {
			name = fmt.Sprintf("Unknown named group: %#04x", id)
		}
		if postQuantumGroups[id] {
			d.PostQuantumKeyAgreement = true
		}
		d.GivenNamedGroups = append(d.GivenNamedGroups, name)
	}

	d.GivenSignatureAlgorithms = renderSignatureSchemes(st.SupportedSignatureAlgorithms)

	d.SessionTicketsSupported = st.SessionTicketsSupported

	for _, cm := range st.CompressionMethods {
		if cm != 0x0 {
			d.TLSCompressionSupported = true
			break
		}
	}
	vers := st.Version
	d.TLSVersion = actualSupportedVersions[vers]

	// Check TLS 1.3's supported_versions extension for the actual TLS version
	// if it was passed in.
	for _, v := range st.SupportedVersions {
		maybeStr, found := actualSupportedVersions[v]
		if found && v > vers {
			vers = v
			d.TLSVersion = maybeStr
		}
	}
	if d.TLSVersion == "" {
		d.TLSVersion = "an unknown version of SSL/TLS"
	}

	d.TLS12ImprovableCutoverPassed = !now.Before(tls12ImprovableCutover)
	d.TLS12BadCutoverPassed = !now.Before(tls12BadCutover)
	d.NoPQImprovableCutoverPassed = !now.Before(noPQImprovableCutover)
	d.NoPQBadCutoverPassed = !now.Before(noPQBadCutover)

	d.Rating = okay

	if !d.EphemeralKeysSupported ||
		vers == tls.VersionTLS11 ||
		(vers <= tls.VersionTLS12 && d.TLS12ImprovableCutoverPassed) ||
		(!d.PostQuantumKeyAgreement && d.NoPQImprovableCutoverPassed) {
		d.Rating = improvable
	}

	if d.TLSCompressionSupported ||
		d.UnknownCipherSuiteSupported ||
		d.BEASTVuln ||
		len(d.InsecureCipherSuites) != 0 ||
		vers <= tls.VersionTLS10 ||
		(vers <= tls.VersionTLS12 && d.TLS12BadCutoverPassed) ||
		(!d.PostQuantumKeyAgreement && d.NoPQBadCutoverPassed) {
		d.Rating = bad
	}

	return d
}

// offersTLS13Handshake reports whether a ClientHello with the given cipher
// suites and supported_versions extension can be answered with a TLS 1.3
// handshake. It needs both a TLS 1.3 cipher suite and the final TLS 1.3
// version: a TLS 1.3 suite listed by a client that won't negotiate TLS 1.3 is
// never used, and the draft versions are not finished by any server now.
func offersTLS13Handshake(suites, versions []uint16) bool {
	if !slices.Contains(versions, uint16(tls.VersionTLS13)) {
		return false
	}
	return slices.ContainsFunc(suites, func(ci uint16) bool { return tls13Suites[ci] })
}

// renderSignatureSchemes maps TLS SignatureScheme codepoints to their IANA
// registry names, falling back to a hex string for unknown values. It always
// returns a non-nil slice so JSON output renders [] rather than null.
func renderSignatureSchemes(schemes []tls.SignatureScheme) []string {
	out := make([]string, 0, len(schemes))
	for _, s := range schemes {
		id := uint16(s)
		name, found := allSignatureSchemes[id]
		if !found {
			name = fmt.Sprintf("Unknown signature scheme: %#04x", id)
		}
		out = append(out, name)
	}
	return out
}
