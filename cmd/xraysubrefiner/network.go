package main

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// serverAddr is the host:port a config connects to, or "" when it has none.
func serverAddr(line string) string {
	host, port, err := extractHostPort(line)
	if err != nil || host == "" || port == 0 {
		return ""
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// networkOf is the address range a host:port belongs to: the /24 of an IPv4
// server, the /48 of an IPv6 one. A domain name is a range of its own.
func networkOf(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return strings.ToLower(host)
	}
	ip = ip.Unmap().WithZone("")
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}
