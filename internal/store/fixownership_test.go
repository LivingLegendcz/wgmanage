package store_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LivingLegendcz/wgmanage/internal/store"
)

// FixOwnership must hand root-owned files in the data dir and in certs/ to
// the data dir owner, but never follow a certs/ symlink, a file symlink or a
// hard link to a file outside the data dir.
func TestFixOwnershipDoesNotFollowLinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const svc = 65534 // nobody
	base := t.TempDir()
	dir := filepath.Join(base, "data")
	outside := filepath.Join(base, "etc")
	os.MkdirAll(dir, 0700)
	os.MkdirAll(outside, 0700)
	os.Chown(dir, svc, svc)

	secret := filepath.Join(outside, "shadow")
	os.WriteFile(secret, []byte("root only"), 0600)
	other := filepath.Join(outside, "other")
	os.WriteFile(other, nil, 0600)

	// Legitimate root-owned leftovers.
	os.WriteFile(filepath.Join(dir, "tokens.yaml"), nil, 0600)
	// Planted links.
	os.Symlink(secret, filepath.Join(dir, "peers.yaml.lock"))
	os.Symlink(outside, filepath.Join(dir, "certs")) // certs/ swapped for a symlink
	if err := os.Link(other, filepath.Join(dir, "hard")); err != nil {
		t.Logf("hard link: %v", err)
	}

	fixed, err := store.FixOwnership(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed) != 1 || filepath.Base(fixed[0]) != "tokens.yaml" {
		t.Fatalf("fixed = %v, want only tokens.yaml", fixed)
	}
	for _, p := range []string{secret, other, outside} {
		if uid := ownerOf(t, p); uid != 0 {
			t.Errorf("%s handed to uid %d", p, uid)
		}
	}
}

func TestFixOwnershipCertsDir(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const svc = 65534
	dir := t.TempDir()
	os.Chown(dir, svc, svc)
	certs := filepath.Join(dir, "certs")
	os.MkdirAll(filepath.Join(certs, "nested"), 0700)
	os.WriteFile(filepath.Join(certs, "selfsigned.crt"), nil, 0600)
	os.WriteFile(filepath.Join(certs, "nested", "x"), nil, 0600)

	fixed, err := store.FixOwnership(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed) != 1 || filepath.Base(fixed[0]) != "selfsigned.crt" {
		t.Fatalf("fixed = %v, want only certs/selfsigned.crt", fixed)
	}
	if uid := ownerOf(t, filepath.Join(certs, "selfsigned.crt")); uid != svc {
		t.Errorf("selfsigned.crt owned by %d", uid)
	}
}
