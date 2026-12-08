package gw

import "golang.org/x/crypto/curve25519"

func curve25519Base(pub, priv *[32]byte) {
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		panic(err) // only for an all-zero key, which ReadKeyFile cannot produce from GenerateNodeKey
	}
	copy(pub[:], out)
}
