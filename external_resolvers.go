package zannotate

import (
	"fmt"
	"net"
	"strings"

	"github.com/zmap/zdns/v2/src/zdns"
)

func configureExternalResolvers(config *zdns.ResolverConfig, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var ipv4, ipv6 []zdns.NameServer
	for _, value := range strings.Split(raw, ",") {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil {
			return fmt.Errorf("invalid explicit DNS resolver IP %q", value)
		}
		if address := ip.To4(); address != nil {
			ipv4 = append(ipv4, zdns.NameServer{IP: address, Port: 53})
		} else {
			ipv6 = append(ipv6, zdns.NameServer{IP: ip, Port: 53})
		}
	}
	config.ExternalNameServersV4, config.ExternalNameServersV6 = ipv4, ipv6
	switch {
	case len(ipv6) == 0:
		config.IPVersionMode = zdns.IPv4Only
	case len(ipv4) == 0:
		config.IPVersionMode = zdns.IPv6Only
	default:
		config.IPVersionMode = zdns.IPv4OrIPv6
	}
	return nil
}
