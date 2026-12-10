package main

import (
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	tls "github.com/jmhodges/howsmyssl/tls1274"
)

// TestTLS12SignaturePairsAreNamed holds allSignatureSchemes to a rule for
// every value below 0x0700, where TLS 1.2's hash and signature pairs live: a
// value has a name exactly when it pairs a hash and a signature that the TLS
// HashAlgorithm and TLS SignatureAlgorithm registries name here, or when the
// TLS SignatureScheme registry names it itself.
func TestTLS12SignaturePairsAreNamed(t *testing.T) {
	// From the TLS HashAlgorithm registry.
	hashes := map[uint16]string{1: "md5", 2: "sha1", 3: "sha224", 4: "sha256", 5: "sha384", 6: "sha512"}
	// From the TLS SignatureAlgorithm registry. rsa is spelled the way the
	// SignatureScheme registry spells it in rsa_pkcs1_sha1.
	signatures := map[uint16]string{1: "rsa_pkcs1", 2: "dsa", 3: "ecdsa"}

	// Values below 0x0700 that the SignatureScheme registry names itself in
	// a way the pairs' rule wouldn't.
	registryNames := map[uint16]string{
		0x0403: "ecdsa_secp256r1_sha256",
		0x0503: "ecdsa_secp384r1_sha384",
		0x0603: "ecdsa_secp521r1_sha512",
		0x0420: "rsa_pkcs1_sha256_legacy",
		0x0520: "rsa_pkcs1_sha384_legacy",
		0x0620: "rsa_pkcs1_sha512_legacy",
	}

	pairs := 0
	for id := uint16(0); id < 0x0700; id++ {
		want := fmt.Sprintf("Unknown signature scheme: %#04x", id)
		hash, hashFound := hashes[id>>8]
		sig, sigFound := signatures[id&0xff]
		if hashFound && sigFound {
			pairs++
			want = sig + "_" + hash
		}
		if name, found := registryNames[id]; found {
			want = name
		}
		got := renderSignatureSchemes([]tls.SignatureScheme{tls.SignatureScheme(id)})
		if !cmp.Equal([]string{want}, got) {
			t.Errorf("%#04x: want %q, got %q", id, want, got)
		}
	}
	if pairs != len(hashes)*len(signatures) {
		t.Errorf("pairs checked: want %d, got %d", len(hashes)*len(signatures), pairs)
	}
}

// TestOpenJDKSignatureAlgorithmsAreNamed checks the signature_algorithms list
// OpenJDK 21.0.13 offered at its defaults, and the three SHA-1 values it adds
// when its jdk.tls.disabledAlgorithms doesn't turn them off, as older JDKs'
// didn't.
func TestOpenJDKSignatureAlgorithmsAreNamed(t *testing.T) {
	clientConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		SignatureAlgorithms: []tls.SignatureScheme{
			0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
			0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b,
			0x0401, 0x0501, 0x0601,
			0x0402, 0x0303, 0x0301, 0x0302,
			0x0203, 0x0201, 0x0202,
		},
	}
	c := connect(t, clientConf)
	ci := pullClientInfo(c, preCutover)
	t.Logf("%#v", ci)

	want := []string{
		"ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512", "ed25519", "ed448",
		"rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512", "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
		"rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
		"dsa_sha256", "ecdsa_sha224", "rsa_pkcs1_sha224", "dsa_sha224",
		"ecdsa_sha1", "rsa_pkcs1_sha1", "dsa_sha1",
	}
	if !cmp.Equal(want, ci.GivenSignatureAlgorithms) {
		t.Errorf("GivenSignatureAlgorithms: want %v, got %v", want, ci.GivenSignatureAlgorithms)
	}
}
