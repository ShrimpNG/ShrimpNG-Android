//go:build android

package net

import (
	"github.com/xtls/xray-core/common/errors"
)

// domain is the sniffed/routing target hostname when available (may be empty).
// localPort is the port the connection reached the inbound on; it tells apart connections
// redirected per app (iptables REDIRECT to a port per UID) in root mode.
var androidProcessFinder func(network, srcIP string, srcPort uint16, destIP string, destPort uint16, domain string, localPort uint16) (int, string, string, error)

func RegisterAndroidProcessFinder(f func(network, srcIP string, srcPort uint16, destIP string, destPort uint16, domain string, localPort uint16) (int, string, string, error)) {
	androidProcessFinder = f
}

func FindProcess(network, srcIP string, srcPort uint16, destIP string, destPort uint16, domain string, localPort uint16) (int, string, string, error) {
	if androidProcessFinder != nil {
		return androidProcessFinder(network, srcIP, srcPort, destIP, destPort, domain, localPort)
	}
	return 0, "", "", errors.New("android process lookup must be registered before use")
}
