package main

import (
	"encoding/binary"

	ztls "github.com/zmap/zcrypto/tls"
)

// fxOldTLSPQConfig is a client whose highest version is TLS 1.2 or older and
// that offers the groups X25519MLKEM768 and X25519. It supports the given
// versions, highest first, and offers the given cipher suites.
//
// zcrypto drops the ML-KEM groups from CurvePreferences when the client's
// highest version is TLS 1.2 or older, so we spell the ClientHello out with a
// ClientFingerprintConfiguration, which puts the groups on the wire exactly as
// given. The hello also carries the supported_versions and empty
// session_ticket extensions that zcrypto sends by itself. Without
// supported_versions, zcrypto panics when a ClientSessionCache is set, as
// connectZtls does: it reads the first of the hello's supported versions.
func fxOldTLSPQConfig(versions []uint16, suites ...uint16) *ztls.Config {
	return &ztls.Config{
		MinVersion: versions[len(versions)-1],
		MaxVersion: versions[0],
		ClientFingerprintConfiguration: &ztls.ClientFingerprintConfiguration{
			HandshakeVersion:   versions[0],
			CipherSuites:       suites,
			CompressionMethods: []uint8{0},
			Extensions: []ztls.ClientExtension{
				&ztls.SNIExtension{Autopopulate: true},
				&ztls.SupportedCurvesExtension{Curves: []ztls.CurveID{0x11ec, ztls.X25519}},
				&ztls.PointFormatExtension{Formats: []uint8{0}},
				&ztls.SignatureAlgorithmExtension{SignatureAndHashes: []uint16{
					uint16(ztls.PSSWithSHA256),
					uint16(ztls.ECDSAWithP256AndSHA256),
					uint16(ztls.PKCS1WithSHA256),
				}},
				&ztls.SecureRenegotiationExtension{},
				&ztls.SessionTicketExtension{},
				&fxSupportedVersionsExtension{versions: versions},
			},
		},
	}
}

// fxSupportedVersionsExtension is the supported_versions extension of a
// ClientHello (RFC 8446, Section 4.2.1), which zcrypto has no
// ClientExtension for.
type fxSupportedVersionsExtension struct {
	versions []uint16
}

func (e *fxSupportedVersionsExtension) Marshal() []byte {
	const extensionSupportedVersions = 43
	b := binary.BigEndian.AppendUint16(nil, extensionSupportedVersions)
	b = binary.BigEndian.AppendUint16(b, uint16(1+2*len(e.versions)))
	b = append(b, uint8(2*len(e.versions)))
	for _, v := range e.versions {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func (e *fxSupportedVersionsExtension) CheckImplemented() error { return nil }

func (e *fxSupportedVersionsExtension) WriteToConfig(*ztls.Config) error { return nil }
