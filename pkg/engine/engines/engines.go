// Package engines picks a container engine client by name.
package engines

import (
	"fmt"
	"os"
	"strings"

	"github.com/ruzfi/vulnsuite/pkg/engine"
	"github.com/ruzfi/vulnsuite/pkg/engine/docker"
	"github.com/ruzfi/vulnsuite/pkg/engine/moby"
)

// Kinds.
const (
	SDK = "sdk" // github.com/moby/moby/client, the official SDK (default)
	API = "api" // the built-in, dependency-free Engine API client
	Env = "VULNSUITE_ENGINE"
)

// Resolve returns the engine kind New would use for kind ("" means
// $VULNSUITE_ENGINE, then sdk), or an error naming an unknown one.
func Resolve(kind string) (string, error) {
	from := "-engine"
	if kind == "" {
		kind, from = os.Getenv(Env), "$"+Env
	}
	switch kind {
	case "", SDK, "moby":
		return SDK, nil
	case API, "docker":
		return API, nil
	}
	return "", fmt.Errorf("unknown engine %q from %s (sdk or api)", kind, from)
}

// New constructs the engine client for kind ("" means $VULNSUITE_ENGINE, then sdk)
// against host ("" means $DOCKER_HOST or the local socket).
func New(kind, host string) (engine.Engine, error) {
	kind, err := Resolve(kind)
	if err != nil {
		return nil, err
	}
	if err := checkSSH(host); err != nil {
		return nil, err
	}
	if kind == API {
		return docker.New(host)
	}
	return moby.New(host)
}

// checkSSH refuses an ssh:// daemon address, given as host, in DOCKER_HOST
// or by the docker context in use: neither engine speaks the docker CLI's
// ssh transport, and the SDK would otherwise fail with a confusing DNS error
// on "user@host" (#173).
func checkSSH(host string) error {
	from := "-docker-host"
	if host == "" {
		ep, err := docker.ResolveEndpoint()
		if err != nil {
			return nil // New reports it
		}
		host, from = ep.Host, "DOCKER_HOST"
		if os.Getenv("DOCKER_HOST") == "" {
			from = "the docker context"
		}
	}
	if !strings.HasPrefix(strings.ToLower(host), "ssh://") {
		return nil
	}
	return fmt.Errorf("ssh:// docker hosts are not supported (%s is %s); forward the remote socket instead, e.g. "+
		"`ssh -nNT -L /tmp/docker.sock:/var/run/docker.sock user@host` and -docker-host unix:///tmp/docker.sock", from, host)
}
