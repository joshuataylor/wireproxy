package wireproxy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/go-ini/ini"
)

func loadIniConfig(config string) (*ini.File, error) {
	iniOpt := ini.LoadOptions{
		Insensitive:            true,
		AllowShadows:           true,
		AllowNonUniqueSections: true,
	}

	return ini.LoadSources(iniOpt, []byte(config))
}

func TestWireguardConfWithoutSubnet(t *testing.T) {
	const config = `
[Interface]
PrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=
Address = 10.5.0.2
DNS = 1.1.1.1

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 94.140.11.15:51820
PersistentKeepalive = 25`
	var cfg DeviceConfig
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	err = ParseInterface(iniData, &cfg)
	if err != nil {
		t.Fatal(err)
	}
}

func TestWireguardConfWithSubnet(t *testing.T) {
	const config = `
[Interface]
PrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=
Address = 10.5.0.2/23
DNS = 1.1.1.1

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 94.140.11.15:51820
PersistentKeepalive = 25`
	var cfg DeviceConfig
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	err = ParseInterface(iniData, &cfg)
	if err != nil {
		t.Fatal(err)
	}
}

func TestWireguardConfWithManyAddress(t *testing.T) {
	const config = `
[Interface]
PrivateKey = mBsVDahr1XIu9PPd17UmsDdB6E53nvmS47NbNqQCiFM=
Address = 100.96.0.190,2606:B300:FFFF:fe8a:2ac6:c7e8:b021:6f5f/128
DNS = 198.18.0.1,198.18.0.2

[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
AllowedIPs = 0.0.0.0/0,::/0
Endpoint = 192.200.144.22:51820`
	var cfg DeviceConfig
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	err = ParseInterface(iniData, &cfg)
	if err != nil {
		t.Fatal(err)
	}
}

// wg-quick allows Address, DNS and AllowedIPs to be repeated, e.g. wgcf
// writes the IPv4 and IPv6 addresses on separate Address lines.
func TestWireguardConfWithRepeatedListKeys(t *testing.T) {
	const config = `
[Interface]
PrivateKey = mBsVDahr1XIu9PPd17UmsDdB6E53nvmS47NbNqQCiFM=
Address = 172.16.0.2/32
Address = 2606:4700:110:8a36::2/128
DNS = 1.1.1.1
DNS = 2606:4700:4700::1111

[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0, 10.0.0.0/8
Endpoint = 192.200.144.22:51820`
	var cfg DeviceConfig
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := ParseInterface(iniData, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := ParsePeers(iniData, &cfg.Peers); err != nil {
		t.Fatal(err)
	}

	if got := fmt.Sprint(cfg.Endpoint); got != "[172.16.0.2 2606:4700:110:8a36::2]" {
		t.Errorf("Address = %s", got)
	}
	if got := fmt.Sprint(cfg.DNS); got != "[1.1.1.1 2606:4700:4700::1111]" {
		t.Errorf("DNS = %s", got)
	}
	if got := fmt.Sprint(cfg.Peers[0].AllowedIPs); got != "[0.0.0.0/0 ::/0 10.0.0.0/8]" {
		t.Errorf("AllowedIPs = %s", got)
	}
}

func TestRepeatedListKeyExpandsEachValue(t *testing.T) {
	t.Setenv("WIREPROXY_TEST_V6", "fd00::2/128")
	iniData, err := loadIniConfig("[Interface]\nAddress = 10.0.0.2/32\nAddress = $WIREPROXY_TEST_V6\n")
	if err != nil {
		t.Fatal(err)
	}
	ips, err := parseCIDRNetIP(iniData.Section("Interface"), "Address")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(ips); got != "[10.0.0.2 fd00::2]" {
		t.Errorf("Address = %s", got)
	}
}

func TestCheckAliveIntervalMustBePositive(t *testing.T) {
	const config = `
[Interface]
PrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=
Address = 10.5.0.2
CheckAlive = 1.1.1.1
CheckAliveInterval = 0

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=`

	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	var cfg DeviceConfig
	if err := ParseInterface(iniData, &cfg); err == nil {
		t.Fatal("expected non-positive CheckAliveInterval to be rejected")
	}
}

func TestInactivityTimeoutCannotBeNegative(t *testing.T) {
	const config = `
[UDPProxyTunnel]
BindAddress = 127.0.0.1:25346
Target = 1.1.1.1:53
InactivityTimeout = -1`

	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := parseUDPProxyTunnelConfig(iniData.Section("UDPProxyTunnel")); err == nil {
		t.Fatal("expected negative InactivityTimeout to be rejected")
	}
}

func TestEmptyPresharedKeyIsUnset(t *testing.T) {
	const config = `
[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
PresharedKey =
AllowedIPs = 0.0.0.0/0`
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	var peers []PeerConfig
	if err := ParsePeers(iniData, &peers); err != nil {
		t.Fatal(err)
	}
	if peers[0].PreSharedKey != strings.Repeat("0", 64) {
		t.Errorf("PreSharedKey = %q, want the all-zero default", peers[0].PreSharedKey)
	}
}

func TestBadPresharedKeyNamesTheKey(t *testing.T) {
	const config = `
[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
PresharedKey = c2hvcnQ=
AllowedIPs = 0.0.0.0/0`
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	var peers []PeerConfig
	err = ParsePeers(iniData, &peers)
	if err == nil || !strings.HasPrefix(err.Error(), "PresharedKey: key should be 32 bytes") {
		t.Errorf("err = %v", err)
	}
}

func TestDuplicatePeerPublicKeyIsRejected(t *testing.T) {
	const config = `
[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:1234

[Peer]
PublicKey = SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=
AllowedIPs = ::/0
Endpoint = 127.0.0.2:1234`
	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	var peers []PeerConfig
	err = ParsePeers(iniData, &peers)
	if err == nil || !strings.Contains(err.Error(), "duplicate [Peer] PublicKey SHnh4C2aDXhp1gjIqceGhJrhOLSeNYcqWLKcYnzj00U=") {
		t.Errorf("err = %v", err)
	}
}
