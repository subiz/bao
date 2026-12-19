package bao

import "testing"

// FakeOpenBaoForTest starts the fake OpenBao of identity_test.go and points
// the package at it, for the tests of baogrpc (package bao_test). The pod
// logs in as the ServiceAccount whose claims setClaims sets; setACL sets
// secret/acl/user (nil: missing).
func FakeOpenBaoForTest(t *testing.T) (setClaims, setACL func(map[string]any)) {
	f := setupOIDC(t)
	setClaims = func(c map[string]any) { f.mu.Lock(); f.claims = c; f.mu.Unlock() }
	setACL = func(a map[string]any) { f.mu.Lock(); f.acl = a; f.mu.Unlock() }
	return setClaims, setACL
}
