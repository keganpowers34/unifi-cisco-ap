package main

import (
	"strings"
	"testing"
)

func TestWPA3OnlyNetwork(t *testing.T) {
	sc := "wireless.1.ssid=guest wifi\nwireless.1.id=3\nwireless.1.parent=wifi1\nwireless.1.devname=wifi1ap0\nwireless.1.status=enabled\n" +
		"aaa.1.devname=wifi1ap0\naaa.1.pmf.mode=2\naaa.1.wpa.key.1.mgmt=SAE\naaa.1.sae.password=Example-Only-1\n"
	p := wifiPlan(sc)
	if len(p) != 1 || p[0].SSID != "guest wifi" || p[0].PSK != "Example-Only-1" || strings.Join(p[0].Bands, ",") != "5ghz" {
		t.Fatalf("%+v", p)
	}
	l := strings.Join(wifiCfgLines(p[0]), "|")
	for _, want := range []string{`wlan unifi3 19 "guest wifi"`, "no radio policy dot11 24ghz", "no security wpa akm psk", "no security wpa wpa2", "security wpa wpa3", "security wpa akm sae", "security pmf mandatory"} {
		if !strings.Contains(l, want) {
			t.Errorf("missing %q in %s", want, strings.ReplaceAll(l, "Example-Only-1", "<psk>"))
		}
	}
	if strings.Contains(l, "pmf optional") {
		t.Error("WPA3-only must not be PMF optional")
	}
	if strings.Index(l, "set-key") > strings.Index(l, "security wpa akm sae") {
		t.Error("passphrase must be set before SAE")
	}
}

func TestUniFiTransitionFromRealConfigShape(t *testing.T) {
	// shape of what UniFi 10.x sends for "WPA2/WPA3" (HouseWiFi): AKM is only SAE, transition flag separate
	sc := "wireless.1.ssid=HouseWiFi\nwireless.1.id=2\nwireless.1.parent=wifi1\nwireless.1.devname=wifi1ap2\nwireless.1.status=enabled\n" +
		"aaa.1.devname=wifi1ap2\naaa.1.pmf.mode=1\naaa.1.wpa3.support=enabled\naaa.1.wpa3.transition=enabled\naaa.1.wpa.key.1.mgmt=SAE\naaa.1.wpa.psk=Example-8\naaa.1.iapp_key=0123456789abcdef0123456789abcdef\n"
	p := wifiPlan(sc)
	if len(p) != 1 || !p[0].Transition || p[0].PSK != "Example-8" {
		t.Fatalf("%+v", p)
	}
	l := strings.Join(wifiCfgLines(p[0]), "|")
	for _, want := range []string{"security wpa wpa2", "security wpa akm psk", "security wpa wpa3", "security wpa akm sae", "security pmf optional"} {
		if !strings.Contains(l, want) {
			t.Errorf("missing %q", want)
		}
	}
	// and WPA3-only with a per-MAC sae.psk entry keeps the network passphrase
	sc2 := strings.Replace(sc, "transition=enabled", "transition=disabled", 1) + "aaa.1.sae.psk.1.psk=Other-pp1\naaa.1.sae.psk.1.mac=00:11:22:33:44:55\n"
	p2 := wifiPlan(strings.Replace(sc2, "pmf.mode=1", "pmf.mode=2", 1))
	l2 := strings.Join(wifiCfgLines(p2[0]), "|")
	if p2[0].PSK != "Example-8" || strings.Contains(l2, "|security wpa akm psk|") || !strings.Contains(l2, "no security wpa wpa2") || !strings.Contains(l2, "pmf mandatory") {
		t.Fatal(p2[0].PSK, l2)
	}
}

func TestTransitionKeepsPMFOptional(t *testing.T) {
	e := wifiNet{ID: "2", SSID: "HouseWiFi", Bands: []string{"5ghz"}, AKM: []string{"SAE", "WPA-PSK"}, PMF: "1", PSK: "x", VLAN: "1"}
	l := strings.Join(wifiCfgLines(e), "|")
	if !strings.Contains(l, "security pmf optional") || !strings.Contains(l, "security wpa akm psk") || !strings.Contains(l, "security wpa akm sae") {
		t.Fatal(l)
	}
}

func TestReportHasSAECaps(t *testing.T) {
	j := buildReport(&apData{Radio: map[int]radioNow{}, CU: map[int]int{}, BSSID: map[string]string{}}, goldenState(), "02:00:5e:10:00:01", "AP", 1)
	if j["fw2_caps"] != 407437312 || j["fw3_caps"] != 206 {
		t.Fatal(j["fw2_caps"], j["fw3_caps"])
	}
	for _, r := range j["radio_table"].([]any) {
		if r.(obj)["radio_caps2"] != int64(31) || r.(obj)["radio_caps"] == int64(0) {
			t.Fatal(r)
		}
	}
}
