// A reference for the ecies5 of nim-hsm made with the standard library of Go (crypto/hpke, crypto/mlkem), no other code.
//
//	gohpke vectors > ecies5.json      seals texts under a fixed test key and writes them with the key
//	gohpke check FILE                 opens every "wrapped" of FILE (made by anything) with the key of the file and prints one line each
package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type master struct {
	PQSeed  string `json:"pq_seed_hex"`
	P256    string `json:"p256_private_hex"`
	P256Pub string `json:"p256_public_hex"`
	PQPub   string `json:"pq_public_hex"`
	FP      string `json:"fingerprint"`
}

type valid struct {
	Name     string `json:"name"`
	AAD      string `json:"aad"`
	PlainHex string `json:"plain_hex"`
	Wrapped  string `json:"wrapped"`
}

type invalid struct {
	Name    string `json:"name"`
	AAD     string `json:"aad"`
	Wrapped string `json:"wrapped"`
	Error   string `json:"error"`
}

type file struct {
	Format  string    `json:"format"`
	Gen     string    `json:"generator"`
	Master  master    `json:"master"`
	Valid   []valid   `json:"valid"`
	Invalid []invalid `json:"invalid"`
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func keys(seedHex, p256Hex string) (hpke.PrivateKey, hpke.PublicKey, master) {
	seed, err := hex.DecodeString(seedHex)
	must(err)
	pq, err := mlkem.NewDecapsulationKey768(seed)
	must(err)
	d, err := hex.DecodeString(p256Hex)
	must(err)
	t, err := ecdh.P256().NewPrivateKey(d)
	must(err)
	priv, err := hpke.NewHybridPrivateKey(pq, t)
	must(err)
	pub := priv.PublicKey()
	sum := sha256.Sum256(pub.Bytes())
	return priv, pub, master{seedHex, p256Hex, hex.EncodeToString(t.PublicKey().Bytes()), hex.EncodeToString(pq.EncapsulationKey().Bytes()), hex.EncodeToString(sum[:])}
}

func seal(pub hpke.PublicKey, fp string, plain, aad []byte) string {
	enc, s, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("hsmgate/ecies5|"+fp))
	must(err)
	ct, err := s.Seal(aad, plain)
	must(err)
	return "ecies5." + fp + "." + hex.EncodeToString(enc) + "." + hex.EncodeToString(ct)
}

func open(priv hpke.PrivateKey, fp string, text string, aad []byte) ([]byte, string) {
	p := strings.Split(text, ".")
	if len(p) != 4 || p[0] != "ecies5" {
		return nil, "damaged"
	}
	if p[1] != fp {
		return nil, "wrong_key"
	}
	enc, err := hex.DecodeString(p[2])
	if err != nil {
		return nil, "damaged"
	}
	ct, err := hex.DecodeString(p[3])
	if err != nil {
		return nil, "damaged"
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("hsmgate/ecies5|"+fp))
	if err != nil {
		return nil, "damaged"
	}
	plain, err := r.Open(aad, ct)
	if err != nil {
		return nil, "damaged"
	}
	return plain, ""
}

func main() {
	const seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	const p256 = "2e57ddf7674a4dbf24ab10f2d6d4d522d15d6379876cd9ac88e02befa4e31600"
	switch os.Args[1] {
	case "vectors":
		priv, pub, m := keys(seed, p256)
		_ = priv
		f := file{Format: "ecies5", Gen: "gohpke (Go 1.27.5 crypto/hpke MLKEM768-P256, HKDF-SHA256, AES-256-GCM); the key is a TEST key, never use it", Master: m}
		cases := []struct {
			name, aad string
			plain     []byte
		}{
			{"dek-32", "cinim/dek/v1|t1", []byte("0123456789abcdef0123456789abcdef")},
			{"short-1", "cinim/dek/v1|org-with-é", []byte{0x7f}},
			{"long-1024", "cinim/dek/v1|big", make([]byte, 1024)},
			{"openbao-seal", "openbao/seal/v1|bao-seal", []byte("a data key of 32 bytes for a seal")},
		}
		for i := range cases[2].plain {
			cases[2].plain[i] = byte(i * 7)
		}
		for _, c := range cases {
			f.Valid = append(f.Valid, valid{c.name, c.aad, hex.EncodeToString(c.plain), seal(pub, m.FP, c.plain, []byte(c.aad))})
		}
		w := f.Valid[0].Wrapped
		parts := strings.Split(w, ".")
		flip := func(h string, at int) string {
			b := []byte(h)
			if b[at] == '0' {
				b[at] = '1'
			} else {
				b[at] = '0'
			}
			return string(b)
		}
		f.Invalid = []invalid{
			{"not-a-wrapped-key", "cinim/dek/v1|t1", "x", "damaged"},
			{"wrong-tag", "cinim/dek/v1|t1", "ecies2." + strings.Join(parts[1:], "."), "damaged"},
			{"other-key", "cinim/dek/v1|t1", "ecies5." + strings.Repeat("ab", 32) + "." + parts[2] + "." + parts[3], "wrong_key"},
			{"other-aad", "cinim/dek/v1|t2", w, "damaged"},
			{"flipped-ciphertext", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + parts[2] + "." + flip(parts[3], 10), "damaged"},
			{"flipped-mlkem-part", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + flip(parts[2], 100) + "." + parts[3], "damaged"},
			{"flipped-point", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + flip(parts[2], 2200) + "." + parts[3], "damaged"},
			{"short-enc", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + parts[2][:200] + "." + parts[3], "damaged"},
			{"no-tag", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + parts[2] + ".00", "damaged"},
			{"three-parts", "cinim/dek/v1|t1", "ecies5." + parts[1] + "." + parts[2], "damaged"},
		}
		out, err := json.MarshalIndent(f, "", "  ")
		must(err)
		fmt.Println(string(out))
	case "check":
		raw, err := os.ReadFile(os.Args[2])
		must(err)
		var f file
		must(json.Unmarshal(raw, &f))
		priv, _, m := keys(f.Master.PQSeed, f.Master.P256)
		for _, v := range f.Valid {
			plain, e := open(priv, m.FP, v.Wrapped, []byte(v.AAD))
			ok := e == "" && hex.EncodeToString(plain) == v.PlainHex
			fmt.Printf("valid %s %v\n", v.Name, ok)
		}
		for _, v := range f.Invalid {
			_, e := open(priv, m.FP, v.Wrapped, []byte(v.AAD))
			fmt.Printf("invalid %s %s want %s %v\n", v.Name, e, v.Error, e == v.Error)
		}
	}
}
