package hash

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vec struct {
	Msg string `json:"msg"`
	MD  string `json:"md"`
}

func loadVectors(t *testing.T) (sha3v, shakev []vec) {
	t.Helper()
	f, err := os.Open("testdata/sha3_acvp.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SHA3  []vec `json:"sha3_256"`
		SHAKE []vec `json:"shake256"`
	}
	if err := json.NewDecoder(zr).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if len(v.SHA3) == 0 || len(v.SHAKE) == 0 {
		t.Fatal("empty vector set")
	}
	return v.SHA3, v.SHAKE
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKAT_SHA3_256 checks Sum256 against the NIST ACVP SHA3-256 vectors.
func TestKAT_SHA3_256(t *testing.T) {
	sha3v, _ := loadVectors(t)
	for i, v := range sha3v {
		got := Sum256(mustHex(t, v.Msg))
		if !bytes.Equal(got[:], mustHex(t, v.MD)) {
			t.Fatalf("vector %d: mismatch", i)
		}
	}
	t.Logf("%d SHA3-256 vectors passed", len(sha3v))
}

// TestKAT_SHAKE256 checks Shake256 against the NIST ACVP SHAKE-256 vectors.
func TestKAT_SHAKE256(t *testing.T) {
	_, shakev := loadVectors(t)
	for i, v := range shakev {
		want := mustHex(t, v.MD)
		got := Shake256(mustHex(t, v.Msg), len(want))
		if !bytes.Equal(got, want) {
			t.Fatalf("vector %d: mismatch", i)
		}
	}
	t.Logf("%d SHAKE256 vectors passed", len(shakev))
}

// TestHUnambiguous checks that moving bytes between parts changes the hash.
func TestHUnambiguous(t *testing.T) {
	a := H([]byte("ab"), []byte("c"))
	b := H([]byte("a"), []byte("bc"))
	c := H([]byte("abc"))
	if a == b || a == c || b == c {
		t.Fatal("concatenation encoding is ambiguous")
	}
}

// TestTaggedSeparation checks that different tags give different hashes of the same data.
func TestTaggedSeparation(t *testing.T) {
	tags := []string{TagST, TagNoPQZK, TagAuth, TagBID, TagBatchAuth, TagCHG, TagTrans, TagShare, TagTxST}
	seen := map[Digest]string{}
	for _, tag := range tags {
		d := Tagged(tag, []byte("same input"))
		if prev, ok := seen[d]; ok {
			t.Fatalf("tags %s and %s collide", prev, tag)
		}
		seen[d] = tag
	}
}
