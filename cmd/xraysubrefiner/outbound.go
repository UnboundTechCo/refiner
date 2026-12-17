package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/proxyman"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// placeholderHost stands in for a server's address while libXray converts a
// plaintext VLESS or Trojan link; see outboundFor.
const placeholderHost = "10.255.255.254"

// outboundFor turns a share link into a built Xray outbound, or an error
// when it can't be built. Legacy vmess links are rewritten first.
//
// Xray's JSON builder refuses VLESS and Trojan without TLS to a public
// address, and libXray goes through it. The app's core (DXcore) doesn't: it
// builds those protocols' settings directly and runs these configs. So for
// them the link is converted with a private placeholder address, which the
// rule allows, and the outbound is built the way DXcore builds it.
func outboundFor(line string) (outbound *core.OutboundHandlerConfig, err error) {
	quietOnce.Do(func() { xlog.RegisterHandler(quietXray{}) })
	// Some malformed values make Xray's builder panic instead of returning an
	// error (a VLESS "encryption" ending in "." does); one bad link must not
	// stop the run.
	defer func() {
		if r := recover(); r != nil {
			outbound, err = nil, fmt.Errorf("xray panicked building it: %v", r)
		}
	}()
	link := line
	if strings.HasPrefix(line, "vmess://") && !strings.Contains(line, "@") {
		converted, err := legacyVmessToURL(line)
		if err != nil {
			return nil, err
		}
		link = converted
	}

	detour, err := detourFor(link)
	if err == nil {
		return detour.Build()
	}
	if !strings.HasPrefix(link, "vless://") && !strings.HasPrefix(link, "trojan://") {
		return nil, err
	}
	plain, perr := plaintextDetour(link)
	if perr != nil {
		return nil, err
	}
	return buildLikeDXcore(plain)
}

// detourFor converts one share link with libXray.
func detourFor(link string) (*conf.OutboundDetourConfig, error) {
	raw, err := share.ConvertShareLinksToXrayJson(link, "")
	if err != nil {
		return nil, err
	}
	return singleOutbound(raw)
}

func singleOutbound(raw []byte) (*conf.OutboundDetourConfig, error) {
	var doc struct {
		Outbounds []conf.OutboundDetourConfig `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Outbounds) != 1 {
		return nil, fmt.Errorf("expected one outbound, got %d", len(doc.Outbounds))
	}
	return &doc.Outbounds[0], nil
}

// plaintextDetour converts link with its server replaced by the private
// placeholder, then puts the real server back.
func plaintextDetour(link string) (*conf.OutboundDetourConfig, error) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("can't place a placeholder in %q", u)
	}
	host := u.Hostname()
	u.Host = net.JoinHostPort(placeholderHost, u.Port())
	raw, err := share.ConvertShareLinksToXrayJson(u.String(), "")
	if err != nil {
		return nil, err
	}
	quoted, _ := json.Marshal(host)
	raw = []byte(strings.ReplaceAll(string(raw), `"`+placeholderHost+`"`, string(quoted)))
	if strings.Contains(string(raw), placeholderHost) {
		return nil, fmt.Errorf("the placeholder ended up inside another value")
	}
	return singleOutbound(raw)
}

// buildLikeDXcore builds a VLESS or Trojan outbound from its settings and
// stream settings directly, as DXcore does, without the JSON builder's
// transport-security rule.
func buildLikeDXcore(detour *conf.OutboundDetourConfig) (*core.OutboundHandlerConfig, error) {
	if detour.Settings == nil {
		return nil, fmt.Errorf("no settings")
	}
	var settings interface{ Build() (proto.Message, error) }
	switch detour.Protocol {
	case "vless":
		settings = &conf.VLessOutboundConfig{}
	case "trojan":
		settings = &conf.TrojanClientConfig{}
	default:
		return nil, fmt.Errorf("protocol %q", detour.Protocol)
	}
	if err := json.Unmarshal(*detour.Settings, settings); err != nil {
		return nil, err
	}
	proxy, err := settings.Build()
	if err != nil {
		return nil, err
	}
	sender := &proxyman.SenderConfig{}
	if detour.StreamSetting != nil {
		stream, err := detour.StreamSetting.Build()
		if err != nil {
			return nil, err
		}
		sender.StreamSettings = stream
	}
	if detour.MuxSettings != nil {
		mux, err := detour.MuxSettings.Build()
		if err != nil {
			return nil, err
		}
		sender.MultiplexSettings = mux
	}
	return &core.OutboundHandlerConfig{
		SenderSettings: serial.ToTypedMessage(sender),
		ProxySettings:  serial.ToTypedMessage(proxy),
	}, nil
}
