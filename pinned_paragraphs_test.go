package main

import (
	"bytes"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// These tests pin every text the page shows inside <main>, whole: each
// paragraph of each section for each thing the section can say, with its
// label, its links and its Learn More link, the box at the top for each
// rating, which sections the page has, and that nothing sits outside the box
// and the sections. page_sections_test.go pins short phrases and the labels;
// these pin the words around them, so a changed, dropped, moved or swapped
// sentence or link fails here.
//
// The cutover fields are set apart from each other here, unlike on the live
// site where the TLS 1.2 and the post-quantum ones flip at the same instants,
// so a section that reads the wrong pair of fields fails too.

var (
	pinnedKeepTagRE = regexp.MustCompile(`(?s)<(/?)(a|span)\b([^>]*)>`)
	pinnedAttrRE    = regexp.MustCompile(`(?s)\s(href|class)="([^"]*)"`)
	pinnedParaOpen  = regexp.MustCompile(`<p\b[^>]*>`)
	pinnedTopBoxRE  = regexp.MustCompile(`(?s)<div class="jumbotron">(.*?)</div>`)
	pinnedMainRE    = regexp.MustCompile(`(?s)<main>(.*?)</main>`)
)

// pinnedMarked is pinnedText, but it keeps each link and span tag, written as
// <a href="..."> or <span class="...">, so the text says where each link goes
// and which label it shows.
func pinnedMarked(raw string) string {
	const lt, gt = "\x00", "\x01"
	s := pinnedKeepTagRE.ReplaceAllStringFunc(raw, func(tag string) string {
		m := pinnedKeepTagRE.FindStringSubmatch(tag)
		attrs := ""
		for _, a := range pinnedAttrRE.FindAllStringSubmatch(m[3], -1) {
			attrs += fmt.Sprintf(` %s="%s"`, a[1], a[2])
		}
		return lt + m[1] + m[2] + attrs + gt
	})
	s = pinnedTagRE.ReplaceAllString(s, " ")
	s = strings.NewReplacer(lt, "<", gt, ">").Replace(s)
	return strings.Join(strings.Fields(html.UnescapeString(s)), " ")
}

// pinnedParagraphs splits a section's raw HTML at each <p> tag and returns the
// marked text before the first one (the heading) and of each paragraph. A
// paragraph runs to the next <p> or the end of the section, so one whose </p>
// is missing still ends where the next one starts, and a list after a
// paragraph is part of it.
//
// A paragraph whose tag is <p id="post-quantum-fix"> is left out: it is the
// advice #1209 adds after the post-quantum finding, pinned by that pull
// request's own TestIndexPostQuantumFix.
func pinnedParagraphs(raw string) (heading string, paras []string) {
	locs := pinnedParaOpen.FindAllStringIndex(raw, -1)
	if len(locs) == 0 {
		return pinnedMarked(raw), nil
	}
	heading = pinnedMarked(raw[:locs[0][0]])
	for i, loc := range locs {
		end := len(raw)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if raw[loc[0]:loc[1]] == `<p id="post-quantum-fix">` {
			continue
		}
		paras = append(paras, pinnedMarked(raw[loc[0]:end]))
	}
	return heading, paras
}

func pinnedRender(t *testing.T, ci *clientInfo) string {
	t.Helper()
	buf := new(bytes.Buffer)
	if err := loadIndex().Execute(buf, ci); err != nil {
		t.Fatalf("rendering the page: %s", err)
	}
	return buf.String()
}

func pinnedLearnMore(anchor string) string {
	return `<a href="/s/about.html/#` + anchor + `">Learn More</a>`
}

const (
	pinnedForwardSecrecy = `<a href="https://en.wikipedia.org/wiki/Forward_secrecy">forward secrecy</a>`
	pinnedCRIME          = `<a href="https://en.wikipedia.org/wiki/CRIME_%28security_exploit%29">CRIME attack</a>`
	pinnedBEAST          = `<a href="https://en.wikipedia.org/wiki/Transport_Layer_Security#BEAST_attack">BEAST attack</a>`
	pinnedCBC            = `<a href="https://en.wikipedia.org/wiki/Cipher_block_chaining#Cipher-block_chaining_.28CBC.29">Cipher-Block Chaining</a>`
	pinnedHarvest        = `<a href="https://en.wikipedia.org/wiki/Harvest_now,_decrypt_later">"harvest now, decrypt later"</a>`

	pinnedGood       = `<span class="label okay">Good</span> `
	pinnedImprovable = `<span class="label improvable">Improvable</span> `
	pinnedBad        = `<span class="label bad">Bad</span> `

	pinnedPQNoCommon = `Your client does not support post-quantum key agreement. Without that support, your traffic could be stored by adversaries today and decrypted once sufficiently powerful quantum computers become available. The expected timeline for cryptographically-relevant quantum computers has shifted earlier, and support for post-quantum cryptography is necessary to defend against ` + pinnedHarvest + ` attacks. `
)

func TestPinnedSectionParagraphs(t *testing.T) {
	tests := []struct {
		name    string
		heading string
		ci      *clientInfo
		want    []string
	}{
		// Version.
		{
			name:    "TLS 1.3",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", TLS12ImprovableCutoverPassed: true, TLS12BadCutoverPassed: true},
			want: []string{
				pinnedGood + `Your client is using TLS 1.3, the most modern version of the encryption protocol. It gives you access to the fastest, most secure encryption possible on the web.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.2 before the cutovers",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.2", NoPQImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
			want: []string{
				pinnedGood + `Your client is using TLS 1.2. TLS 1.2 is being phased out with TLS 1.3 taking its place. On June 14th, 2026 at 10 AM PT, TLS 1.2 clients will be marked as Improvable, and on December 14th, 2026 at 10 AM PT, they will be marked as Bad. Upgrading to TLS 1.3 protects against downgrade attacks, gives lower-latency handshakes, and is the only version that supports modern post-quantum algorithm.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.2 after the Improvable cutover",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.2", TLS12ImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
			want: []string{
				pinnedImprovable + `Your client is using TLS 1.2. TLS 1.3 is the most modern version with significant security and performance improvements, and TLS 1.2 is no longer to be used. Upgrading to TLS 1.3 protects against downgrade attacks, gives lower-latency handshakes, and is the only version that supports modern post-quantum algorithms. On December 14th, 2026, TLS 1.2 clients will be marked as Bad. Please upgrade to TLS 1.3 before then.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.2 after the Bad cutover",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.2", TLS12ImprovableCutoverPassed: true, TLS12BadCutoverPassed: true},
			want: []string{
				pinnedBad + `Your client is using TLS 1.2. TLS 1.3 is the most modern version with significant security and performance improvements, and TLS 1.2 is no longer to be used. Upgrading to TLS 1.3 protects against downgrade attacks, gives lower-latency handshakes, and is the only version that supports modern post-quantum algorithms.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.1 before the Bad cutover",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.1", TLS12ImprovableCutoverPassed: true, NoPQImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
			want: []string{
				pinnedImprovable + `Your client is using TLS 1.1. It is not susceptible to the BEAST attack, but it doesn't have AES-GCM available and is well behind the modern versions of the protocol. On December 14th, 2026 at 10 AM PT, TLS 1.1 will be marked as Bad alongside TLS 1.2. Upgrading to TLS 1.3 protects against downgrade attacks and is required for modern post-quantum key agreement.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.1 after the Bad cutover",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.1", TLS12BadCutoverPassed: true},
			want: []string{
				pinnedBad + `Your client is using TLS 1.1. It doesn't support post-quantum algorithms, doesn't have forward secrecy baked-in, and is vulnerable to various attacks. Upgrading to TLS 1.3 protects against downgrade attacks, gives lower-latency handshakes, and is the only version that supports modern post-quantum algorithms.`,
				pinnedLearnMore("version"),
			},
		},
		{
			name:    "TLS 1.0",
			heading: "Version",
			ci:      &clientInfo{TLSVersion: "TLS 1.0"},
			want: []string{
				pinnedBad + `Your client is using TLS 1.0, which is very old, possibly susceptible to the BEAST attack, and doesn't have the best cipher suites available on it. Additions like AES-GCM, and SHA256 to replace MD5-SHA-1 are unavailable to a TLS 1.0 client as well as many more modern cipher suites.`,
				pinnedLearnMore("version"),
			},
		},

		// Post-quantum key agreement.
		{
			name:    "post-quantum",
			heading: "Post-Quantum Key Agreement",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", PostQuantumKeyAgreement: true, NoPQImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
			want: []string{
				pinnedGood + `Your client supports post-quantum key agreement. This protects your connections against attacks by future cryptographically-relevant quantum computers.`,
				pinnedLearnMore("post-quantum-key-agreement"),
			},
		},
		{
			name:    "no post-quantum before the cutovers",
			heading: "Post-Quantum Key Agreement",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", TLS12ImprovableCutoverPassed: true, TLS12BadCutoverPassed: true},
			want: []string{
				pinnedGood + pinnedPQNoCommon + `On June 14th, 2026 at 10 AM PT, clients without post-quantum key agreement will be marked as Improvable, and on December 14th, 2026 at 10 AM PT they will be marked as Bad.`,
				pinnedLearnMore("post-quantum-key-agreement"),
			},
		},
		{
			name:    "no post-quantum after the Improvable cutover",
			heading: "Post-Quantum Key Agreement",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", NoPQImprovableCutoverPassed: true, TLS12BadCutoverPassed: true},
			want: []string{
				pinnedImprovable + pinnedPQNoCommon + `As of June 14th, 2026 at 10 AM PT, clients without post-quantum key agreement are marked as Improvable. On December 14th, 2026 at 10 AM PT, they will be marked as Bad.`,
				pinnedLearnMore("post-quantum-key-agreement"),
			},
		},
		{
			name:    "no post-quantum after the Bad cutover",
			heading: "Post-Quantum Key Agreement",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", NoPQImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
			want: []string{
				pinnedBad + pinnedPQNoCommon + `Clients without post-quantum key agreement are marked as Bad.`,
				pinnedLearnMore("post-quantum-key-agreement"),
			},
		},

		// Ephemeral keys.
		{
			name:    "ephemeral keys",
			heading: "Ephemeral Key Support",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", EphemeralKeysSupported: true},
			want: []string{
				pinnedGood + `Ephemeral keys are used in some of the cipher suites your client supports. This means your client may be used to provide ` + pinnedForwardSecrecy + ` if the server supports it. This greatly increases your protection against snoopers, including global passive adversaries who scoop up large amounts of encrypted traffic and store them until their attacks (or their computers) improve.`,
				pinnedLearnMore("ephemeral-key-support"),
			},
		},
		{
			name:    "no ephemeral keys",
			heading: "Ephemeral Key Support",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", SessionTicketsSupported: true},
			want: []string{
				pinnedImprovable + `Ephemeral keys are not used in any of the cipher suites your client supports. This means your client cannot be used to provide ` + pinnedForwardSecrecy + `. Without it, global passive adversaries will be able to scoop up all of your encrypted traffic and decode it when their attacks or their computers are faster. This is actually happening.`,
				pinnedLearnMore("ephemeral-key-support"),
			},
		},

		// Session tickets.
		{
			name:    "session tickets",
			heading: "Session Ticket Support",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", SessionTicketsSupported: true},
			want: []string{
				pinnedGood + `Session tickets are supported in your client. Services you use will be able to scale out their TLS connections more easily with this feature.`,
				pinnedLearnMore("session-ticket-support"),
			},
		},
		{
			name:    "no session tickets",
			heading: "Session Ticket Support",
			ci:      &clientInfo{TLSVersion: "TLS 1.3", EphemeralKeysSupported: true},
			want: []string{
				pinnedImprovable + `Session tickets are not supported in your client. Without them, services will have a harder time making your client's connections fast. Generally, clients with ephemeral key support get this for free.`,
				pinnedLearnMore("session-ticket-support"),
			},
		},

		// Compression.
		{
			name:    "compression",
			heading: "TLS Compression",
			ci:      &clientInfo{TLSVersion: "TLS 1.0", TLSCompressionSupported: true},
			want: []string{
				pinnedBad + `Your TLS client supports compressing the settings that encrypt your connection. This is really not good. It makes your TLS connections susceptible to the ` + pinnedCRIME + ` and your encrypted data could be leaked!`,
				pinnedLearnMore("tls-compression"),
			},
		},
		{
			name:    "no compression",
			heading: "TLS Compression",
			ci:      &clientInfo{TLSVersion: "TLS 1.3"},
			want: []string{
				pinnedGood + `Your TLS client does not attempt to compress the settings that encrypt your connection, avoiding information leaks from the ` + pinnedCRIME + `.`,
				pinnedLearnMore("tls-compression"),
			},
		},

		// Insecure cipher suites. The page lists them in the order of their
		// names, each with its reasons made into one sentence.
		{
			name:    "insecure cipher suites",
			heading: "Insecure Cipher Suites",
			ci: &clientInfo{
				TLSVersion: "TLS 1.2",
				InsecureCipherSuites: map[string][]string{
					"TLS_RSA_WITH_RC4_128_SHA":       {rc4Reason},
					"TLS_RSA_EXPORT_WITH_RC4_40_MD5": {fewBitReason, rc4Reason},
					"TLS_DH_anon_EXPORT_WITH_RC4_40_MD5": {
						fewBitReason, nullAuthReason, rc4Reason,
					},
				},
			},
			want: []string{
				pinnedBad + `Your client supports cipher suites that are known to be insecure: ` +
					`TLS_DH_anon_EXPORT_WITH_RC4_40_MD5: This cipher suite uses keys smaller than 128 bits in its encryption, is open to man-in-the-middle attacks because it does not authenticate the server, and uses RC4 which has insecure biases in its output. ` +
					`TLS_RSA_EXPORT_WITH_RC4_40_MD5: This cipher suite uses keys smaller than 128 bits in its encryption, and uses RC4 which has insecure biases in its output. ` +
					`TLS_RSA_WITH_RC4_128_SHA: This cipher suite uses RC4 which has insecure biases in its output.`,
				pinnedLearnMore("insecure-cipher-suites"),
			},
		},
		{
			name:    "no insecure cipher suites",
			heading: "Insecure Cipher Suites",
			ci:      &clientInfo{TLSVersion: "TLS 1.3"},
			want: []string{
				pinnedGood + `Your client doesn't use any cipher suites that are known to be insecure.`,
				pinnedLearnMore("insecure-cipher-suites"),
			},
		},

		// BEAST.
		{
			name:    "open to BEAST",
			heading: "BEAST Vulnerability",
			ci:      &clientInfo{TLSVersion: "TLS 1.0", BEASTVuln: true, AbleToDetectNMinusOneSplitting: true},
			want: []string{
				pinnedBad + `Your client is open to the ` + pinnedBEAST + `. It's using TLS 1.0 or earlier while also supporting a cipher suite that uses ` + pinnedCBC + ` and doesn't implement the 1/n-1 record splitting mitigation. That combination will leak information.`,
				pinnedLearnMore("beast-vulnerability"),
			},
		},
		{
			name:    "probably open to BEAST",
			heading: "BEAST Vulnerability",
			ci:      &clientInfo{TLSVersion: "TLS 1.0", BEASTVuln: true},
			want: []string{
				pinnedBad + `Your client is probably open to the ` + pinnedBEAST + ` because it's using TLS 1.0 or earlier while also supporting a cipher suite that uses ` + pinnedCBC + `. However, the CBC cipher suites your client supports is not one How's My SSL is able to use, so it was unable to determine if your client implements the 1/n-1 record splitting mitigation. Clients with that uncommon of cipher suite selection rarely implement it, however, so it's best to assume the worst.`,
				pinnedLearnMore("beast-vulnerability"),
			},
		},
		{
			name:    "BEAST mitigated",
			heading: "BEAST Vulnerability",
			ci:      &clientInfo{TLSVersion: "TLS 1.0", AbleToDetectNMinusOneSplitting: true},
			want: []string{
				pinnedGood + `Your client is not vulnerable to the ` + pinnedBEAST + `. While it's using TLS 1.0 in conjunction with ` + pinnedCBC + ` cipher suites, it has implemented the 1/n-1 record splitting mitigation.`,
				pinnedLearnMore("beast-vulnerability"),
			},
		},
		{
			name:    "BEAST not possible",
			heading: "BEAST Vulnerability",
			ci:      &clientInfo{TLSVersion: "TLS 1.3"},
			want: []string{
				pinnedGood + `Your client is not vulnerable to the ` + pinnedBEAST + ` because it's using a TLS protocol newer than TLS 1.0. The BEAST attack is only possible against clients using TLS 1.0 or earlier using ` + pinnedCBC + ` cipher suites that do not implement the 1/n-1 record splitting mitigation.`,
				pinnedLearnMore("beast-vulnerability"),
			},
		},

		// Unknown cipher suites. Without one, the section isn't on the page;
		// TestPinnedSectionHeadings checks that.
		{
			name:    "unknown cipher suite",
			heading: "Unknown Cipher Suites Supported",
			ci:      &clientInfo{TLSVersion: "TLS 1.2", UnknownCipherSuiteSupported: true},
			want: []string{
				pinnedBad + `Your client is using a cipher suite this app doesn't recognize. It's not in the standards and almost certainly not secure. Watch out.`,
				pinnedLearnMore("unknown-cipher-suites-supported"),
			},
		},

		// The three lists, each in the order the client sent it.
		{
			name:    "cipher suites",
			heading: "Given Cipher Suites",
			ci: &clientInfo{
				TLSVersion:               "TLS 1.3",
				GivenCipherSuites:        []string{"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"},
				GivenNamedGroups:         []string{"X25519MLKEM768", "X25519"},
				GivenSignatureAlgorithms: []string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
			},
			want: []string{
				`The cipher suites your client said it supports, in the order it sent them, are: TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256`,
				pinnedLearnMore("given-cipher-suites"),
			},
		},
		{
			name:    "named groups",
			heading: "Given Named Groups",
			ci: &clientInfo{
				TLSVersion:               "TLS 1.3",
				GivenCipherSuites:        []string{"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"},
				GivenNamedGroups:         []string{"X25519MLKEM768", "X25519"},
				GivenSignatureAlgorithms: []string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
			},
			want: []string{
				`The named groups your client said it supports, in the order it sent them, are: X25519MLKEM768 X25519`,
				pinnedLearnMore("given-named-groups"),
			},
		},
		{
			name:    "signature algorithms",
			heading: "Given Signature Algorithms",
			ci: &clientInfo{
				TLSVersion:               "TLS 1.3",
				GivenCipherSuites:        []string{"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"},
				GivenNamedGroups:         []string{"X25519MLKEM768", "X25519"},
				GivenSignatureAlgorithms: []string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256"},
			},
			want: []string{
				`The signature algorithms your client said it supports, in the order it sent them, are: ecdsa_secp256r1_sha256 rsa_pss_rsae_sha256`,
				pinnedLearnMore("given-signature-algorithms"),
			},
		},
		{
			name:    "no signature algorithms",
			heading: "Given Signature Algorithms",
			ci:      &clientInfo{TLSVersion: "TLS 1.2", GivenCipherSuites: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}, GivenNamedGroups: []string{"secp256r1"}},
			want: []string{
				`Your client didn't send any signature algorithms.`,
				pinnedLearnMore("given-signature-algorithms"),
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			heading, got := pinnedParagraphs(pinnedSection(t, tc.ci, tc.heading))
			if heading != tc.heading {
				t.Errorf("section %q: text before its first paragraph is %q, want only the heading", tc.heading, heading)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("section %q paragraphs:\n got: %q\nwant: %q", tc.heading, got, tc.want)
			}
		})
	}
}

func TestPinnedTopBox(t *testing.T) {
	const rest = `. Check out the sections below for information about the SSL/TLS client you used to render this page. Yeah, we <a href="/s/about.html#tls-vs-ssl">really mean "TLS"</a>, not "SSL".`
	tests := []struct {
		rating rating
		want   string
	}{
		{okay, `Your SSL client is <span class="hero-unit-okay">Probably Okay</span>` + rest},
		{improvable, `Your SSL client is <span class="hero-unit-improvable">Improvable</span>` + rest},
		{bad, `Your SSL client is <span class="hero-unit-bad">Bad</span>` + rest},
	}
	for _, tc := range tests {
		t.Run(string(tc.rating), func(t *testing.T) {
			// A client for which every section says something, so a
			// sentence from any of them that moves into the box fails.
			page := pinnedRender(t, &clientInfo{
				TLSVersion:                  "TLS 1.0",
				Rating:                      tc.rating,
				TLSCompressionSupported:     true,
				BEASTVuln:                   true,
				UnknownCipherSuiteSupported: true,
				InsecureCipherSuites:        map[string][]string{"TLS_RSA_WITH_RC4_128_SHA": {rc4Reason}},
				GivenCipherSuites:           []string{"TLS_RSA_WITH_RC4_128_SHA"},
			})
			m := pinnedTopBoxRE.FindAllStringSubmatch(page, -1)
			if len(m) != 1 {
				t.Fatalf("want one top box, got %d", len(m))
			}
			if got := pinnedMarked(m[0][1]); got != tc.want {
				t.Errorf("top box:\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}

func TestPinnedSectionHeadings(t *testing.T) {
	all := []string{
		"Version",
		"Post-Quantum Key Agreement",
		"Ephemeral Key Support",
		"Session Ticket Support",
		"TLS Compression",
		"Insecure Cipher Suites",
		"BEAST Vulnerability",
		"Unknown Cipher Suites Supported",
		"Given Cipher Suites",
		"Given Named Groups",
		"Given Signature Algorithms",
	}
	withoutUnknown := slices.DeleteFunc(slices.Clone(all), func(h string) bool { return h == "Unknown Cipher Suites Supported" })
	tests := []struct {
		name string
		ci   *clientInfo
		want []string
	}{
		{"unknown cipher suite", &clientInfo{TLSVersion: "TLS 1.2", UnknownCipherSuiteSupported: true}, all},
		{"no unknown cipher suite", &clientInfo{TLSVersion: "TLS 1.3", PostQuantumKeyAgreement: true, EphemeralKeysSupported: true, SessionTicketsSupported: true}, withoutUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page := pinnedRender(t, tc.ci)
			var got []string
			for _, m := range pinnedSectionRE.FindAllStringSubmatch(page, -1) {
				hm := pinnedHeadingRE.FindStringSubmatch(m[1])
				if hm == nil {
					t.Errorf("a section has no heading: %q", pinnedText(m[1]))
					continue
				}
				got = append(got, pinnedText(hm[1]))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("section headings:\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}

// TestPinnedNothingOutsideSections checks that, inside <main>, the page shows
// no text but the top box and the sections, for clients that reach each
// branch of the page.
func TestPinnedNothingOutsideSections(t *testing.T) {
	clients := []*clientInfo{
		{TLSVersion: "TLS 1.3", Rating: okay, PostQuantumKeyAgreement: true, EphemeralKeysSupported: true, SessionTicketsSupported: true, GivenCipherSuites: []string{"TLS_AES_128_GCM_SHA256"}, GivenNamedGroups: []string{"X25519MLKEM768"}, GivenSignatureAlgorithms: []string{"ed25519"}},
		{TLSVersion: "TLS 1.2", Rating: improvable, TLS12ImprovableCutoverPassed: true, NoPQImprovableCutoverPassed: true, UnknownCipherSuiteSupported: true},
		{TLSVersion: "TLS 1.2", Rating: bad, TLS12ImprovableCutoverPassed: true, TLS12BadCutoverPassed: true, NoPQImprovableCutoverPassed: true, NoPQBadCutoverPassed: true},
		{TLSVersion: "TLS 1.2", Rating: okay},
		{TLSVersion: "TLS 1.1", Rating: improvable},
		{TLSVersion: "TLS 1.1", Rating: bad, TLS12ImprovableCutoverPassed: true, TLS12BadCutoverPassed: true},
		{TLSVersion: "TLS 1.0", Rating: bad, TLSCompressionSupported: true, BEASTVuln: true, InsecureCipherSuites: map[string][]string{"TLS_RSA_WITH_RC4_128_SHA": {rc4Reason}}},
		{TLSVersion: "TLS 1.0", Rating: bad, BEASTVuln: true, AbleToDetectNMinusOneSplitting: true},
		{TLSVersion: "TLS 1.0", Rating: okay, AbleToDetectNMinusOneSplitting: true},
	}
	for i, ci := range clients {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			m := pinnedMainRE.FindStringSubmatch(pinnedRender(t, ci))
			if m == nil {
				t.Fatalf("the page has no <main>")
			}
			rest := pinnedTopBoxRE.ReplaceAllString(m[1], "")
			rest = pinnedSectionRE.ReplaceAllString(rest, "")
			if got := pinnedMarked(rest); got != "" {
				t.Errorf("text outside the top box and the sections: %q", got)
			}
		})
	}
}
