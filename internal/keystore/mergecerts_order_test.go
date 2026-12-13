package keystore

import (
	"bytes"
	"testing"

	"neutrino/internal/keymodel"
)

// TestMergeCertsLaterEndorser: a device whose confirmation comes from a
// device listed after it in the same batch of certificates is valid.
func TestMergeCertsLaterEndorser(t *testing.T) {
	const now int64 = 1_800_000_000
	r, err := keymodel.RootFromSeed(bytes.Repeat([]byte{3}, 64))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*keymodel.DeviceKey{}
	certs := map[string]keymodel.DeviceCert{}
	for _, n := range []string{"A", "B", "P", "C"} {
		if keys[n], err = keymodel.GenerateDeviceKey(); err != nil {
			t.Fatal(err)
		}
		certs[n] = keymodel.IssueCert(r, keys[n].Public(), now)
	}
	endorse := func(target string, by ...string) {
		c := certs[target]
		for _, s := range by {
			c.Endorse(keys[s])
		}
		certs[target] = c
	}
	endorse("B", "A")
	endorse("C", "A", "B")
	endorse("P", "A", "C")
	g := keymodel.NewGraph(r.Public(), 2)
	if !mergeCerts(g, []keymodel.DeviceCert{certs["A"], certs["B"]}, now) {
		t.Fatal("first merge changed nothing")
	}
	mergeCerts(g, []keymodel.DeviceCert{certs["P"], certs["C"]}, now)
	if st, _ := g.State(keys["P"].ID(), now); st != keymodel.Valid {
		t.Fatalf("P, confirmed by A and by C listed after it: %v", st)
	}
}
