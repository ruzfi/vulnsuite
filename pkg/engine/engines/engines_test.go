package engines

import (
	"strings"
	"testing"
)

// #173: an ssh:// daemon address is refused with a clear message, not a DNS
// error, on both engines and whether given as -docker-host or DOCKER_HOST.
func TestSSHHostUnsupported(t *testing.T) {
	for _, kind := range []string{SDK, API} {
		_, err := New(kind, "ssh://nobody@127.0.0.1")
		if err == nil || !strings.Contains(err.Error(), "ssh:// docker hosts are not supported") {
			t.Errorf("%s -docker-host ssh://: %v", kind, err)
		}
		t.Setenv("DOCKER_HOST", "ssh://nobody@127.0.0.1")
		_, err = New(kind, "")
		if err == nil || !strings.Contains(err.Error(), "DOCKER_HOST") {
			t.Errorf("%s DOCKER_HOST=ssh://: %v", kind, err)
		}
		t.Setenv("DOCKER_HOST", "")
	}
}
