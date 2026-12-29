package winsvc

import "testing"

func TestServiceSID(t *testing.T) {
	// The documented SID of a service that every Windows machine has.
	const want = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	if got := serviceSID("TrustedInstaller"); got != want {
		t.Errorf("got %s", got)
	}
}
