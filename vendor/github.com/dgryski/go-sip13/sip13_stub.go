//go:build (amd64 || arm64) && !purego

package sip13

//go:generate go run -modfile=tools.mod _avo/asm.go -arch amd64,arm64 -out sip13.s
//go:noescape

func Sum64(k0, k1 uint64, p []byte) uint64

//go:noescape
func Sum64Str(k0, k1 uint64, p string) uint64
