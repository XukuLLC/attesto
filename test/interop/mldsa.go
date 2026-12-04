package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

type result struct {
	Public    string `json:"public"`
	Signature string `json:"signature"`
	Verified  bool   `json:"verified"`
}

func main() {
	if len(os.Args) != 5 {
		panic("usage: mldsa ALGORITHM SEED MESSAGE SIGNATURE")
	}

	params, err := parameters(os.Args[1])
	must(err)
	seed := decode(os.Args[2])
	message := decode(os.Args[3])
	attestoSignature := decode(os.Args[4])

	private, err := mldsa.NewPrivateKey(params, seed)
	must(err)
	goSignature, err := private.SignDeterministic(message, nil)
	must(err)
	verified := mldsa.Verify(private.PublicKey(), message, attestoSignature, nil) == nil

	must(json.NewEncoder(os.Stdout).Encode(result{
		Public:    encode(private.PublicKey().Bytes()),
		Signature: encode(goSignature),
		Verified:  verified,
	}))
}

func parameters(alg string) (mldsa.Parameters, error) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), nil
	case "ML-DSA-65":
		return mldsa.MLDSA65(), nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func decode(value string) []byte {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	must(err)
	return decoded
}

func encode(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
