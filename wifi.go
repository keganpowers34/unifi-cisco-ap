package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// UniFi Wi-Fi networks -> Cisco 9800 WLANs (UniFi is the source of truth).
// Each UniFi network wireless.N.id becomes WLAN "unifi<id>" (WLAN id 16+<id>) on the default policy tag;
// other WLANs are taken off the tag and shut, never deleted. Passphrases stay in RAM and in the IOS config only.

const policyTag, policyProf = "default-policy-tag", "default-policy-profile"

type kv struct{ k, v string }

func kvLines(txt string) []kv {
	var out []kv
	for _, line := range strings.Split(txt, "\n") {
		if i := strings.Index(line, "="); i > 0 {
			out = append(out, kv{strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])})
		}
	}
	return out
}

type wifiNet struct {
	ID, SSID string
	Bands    []string
	Hidden   bool
	VLAN     string
	AKM      []string
	PMF      string
	PSK      string
	// Transition = UniFi "WPA2/WPA3": AKM is just SAE, PSK clients are allowed via aaa.N.wpa3.transition=enabled
	Transition bool
}

var (
	reWField = regexp.MustCompile(`^wireless\.([0-9]+)\.(ssid|parent|hide_ssid|status|id|usage|vlan|devname)$`)
	reAField = regexp.MustCompile(`^aaa\.([0-9]+)\.(.*)$`)
	rePSKKey = regexp.MustCompile(`^wpa\.psk$|^wpa_psk$|\.psk$|^psk$|passphrase|sae[._]password`)
	reAKMKey = regexp.MustCompile(`^wpa\.key\.[0-9]+\.mgmt$|^wpa\.key_mgmt$`)
	reInt    = regexp.MustCompile(`^-?[0-9]+$`)
	reSkip   = regexp.MustCompile(`^(element-|vwire-)`)
)

func wifiPlan(sc string) []wifiNet {
	W := map[string]string{}
	A := map[int]map[string]string{}
	for _, e := range kvLines(sc) {
		if m := reWField.FindStringSubmatch(e.k); m != nil {
			W["w"+m[1]+","+m[2]] = e.v
		}
		if m := reAField.FindStringSubmatch(e.k); m != nil {
			n := atoi(m[1])
			if A[n] == nil {
				A[n] = map[string]string{}
			}
			A[n][m[2]] = e.v
		}
	}
	var ids []string
	P := map[string]*wifiNet{}
	for n := 1; ; n++ {
		w := func(f string) (string, bool) { v, ok := W[fmt.Sprintf("w%d,%s", n, f)]; return v, ok }
		ssid, ok := w("ssid")
		if !ok {
			break
		}
		id, okID := w("id")
		parent, okP := w("parent")
		if !okID || !okP {
			continue
		}
		if st, ok := w("status"); ok && st != "enabled" {
			continue
		}
		if reSkip.MatchString(ssid) {
			continue
		}
		p := P[id]
		if p == nil {
			p = &wifiNet{ID: id, SSID: ssid, VLAN: "1", PMF: "0"}
			if h, ok := w("hide_ssid"); ok && h == "true" {
				p.Hidden = true
			}
			if v, ok := w("vlan"); ok && reInt.MatchString(v) {
				p.VLAN = v
			}
			dev, _ := w("devname")
			for m := 1; hasKey(A[m], "devname"); m++ {
				if A[m]["devname"] != dev {
					continue
				}
				keys := make([]string, 0, len(A[m]))
				for k := range A[m] {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					v := A[m][k]
					if rePSKKey.MatchString(k) {
						p.PSK = v
					}
					if reAKMKey.MatchString(k) {
						p.AKM = append(p.AKM, strings.Fields(v)...)
					}
					if k == "pmf.mode" {
						p.PMF = v
					}
					if k == "wpa3.transition" {
						p.Transition = v == "enabled"
					}
				}
			}
			P[id] = p
			ids = append(ids, id)
		}
		band := "5ghz"
		if parent == "wifi0" {
			band = "24ghz"
		}
		if !contains(p.Bands, band) {
			p.Bands = append(p.Bands, band)
		}
	}
	out := make([]wifiNet, 0, len(ids))
	for _, id := range ids {
		p := P[id]
		sort.Strings(p.Bands)
		p.AKM = uniqSorted(p.AKM)
		out = append(out, *p)
	}
	return out
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func uniqSorted(l []string) []string {
	m := map[string]bool{}
	out := []string{}
	for _, x := range l {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func ssidArg(s string) string {
	if strings.ContainsAny(s, " \"") {
		return "\"" + strings.ReplaceAll(s, "\"", "") + "\""
	}
	return s
}

func wifiCfgLines(e wifiNet) []string {
	name := "unifi" + e.ID
	wid := 16 + atoi(e.ID)
	sae := contains(e.AKM, "SAE")
	wpa2 := len(e.AKM) == 0 || (sae && e.Transition)
	for _, a := range e.AKM {
		if strings.Contains(a, "PSK") {
			wpa2 = true
		}
	}
	L := []string{fmt.Sprintf("wlan %s %d %s", name, wid, ssidArg(e.SSID)), "shutdown"}
	for _, b := range []string{"24ghz", "5ghz"} {
		if contains(e.Bands, b) {
			L = append(L, "radio policy dot11 "+b)
		} else {
			L = append(L, "no radio policy dot11 "+b)
		}
	}
	L = append(L, "no security ft adaptive", "no security wpa akm dot1x", "security wpa psk set-key ascii 0 "+e.PSK)
	if wpa2 {
		L = append(L, "security wpa wpa2", "security wpa akm psk")
	} else {
		L = append(L, "no security wpa akm psk", "no security wpa wpa2")
	}
	if sae {
		L = append(L, "security wpa wpa3", "security wpa akm sae")
	} else {
		L = append(L, "no security wpa akm sae", "no security wpa wpa3")
	}
	switch {
	case e.PMF == "2" || (sae && !wpa2):
		L = append(L, "security pmf mandatory")
	case sae || e.PMF == "1":
		L = append(L, "security pmf optional")
	default:
		L = append(L, "no security pmf mandatory", "no security pmf optional")
	}
	if e.Hidden {
		L = append(L, "no broadcast-ssid")
	} else {
		L = append(L, "broadcast-ssid")
	}
	return append(L, "no shutdown", "exit")
}

// planSig identifies a plan without storing the passphrase (salted digest).
func planSig(plan []wifiNet) string {
	h := sha256.New()
	for _, e := range plan {
		fmt.Fprintf(h, "%s|%s|%v|%v|%s|%v|%s|%v|", e.ID, e.SSID, e.Bands, e.Hidden, e.VLAN, e.AKM, e.PMF, e.Transition)
		ph := sha256.Sum256([]byte("unifiap-psk:" + e.PSK))
		h.Write(ph[:])
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

var reWlanProf = regexp.MustCompile(`(?m)^([0-9]+) +(\S+) `)

func ciscoWLANs(r Runner) ([][2]string, error) {
	s, err := r.Run("show wlan summary")
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, m := range reWlanProf.FindAllStringSubmatch(s, -1) {
		out = append(out, [2]string{m[1], m[2]})
	}
	return out, nil
}

// wifiApplyLines returns the full config line list (with the PSK) plus the WLAN profile names kept.
func wifiApplyLines(plan []wifiNet, cisco [][2]string, logf func(string, ...any)) ([]string, []string, []string) {
	var cfg, keep, others []string
	for _, e := range plan {
		if e.PSK == "" && strings.Join(e.AKM, " ") != "OPEN" {
			logf("Wi-Fi: %s has no passphrase in the UniFi config - skipped", e.SSID)
			continue
		}
		cfg = append(cfg, wifiCfgLines(e)...)
		keep = append(keep, "unifi"+e.ID)
	}
	if len(keep) == 0 {
		return nil, nil, nil
	}
	cfg = append(cfg, "wireless tag policy "+policyTag)
	for _, w := range keep {
		cfg = append(cfg, "wlan "+w+" policy "+policyProf)
	}
	for _, c := range cisco {
		if !contains(keep, c[1]) {
			others = append(others, c[1])
			cfg = append(cfg, "no wlan "+c[1]+" policy "+policyProf)
		}
	}
	cfg = append(cfg, "exit")
	for _, c := range cisco {
		if contains(others, c[1]) {
			cfg = append(cfg, "wlan "+c[1], "shutdown", "exit")
		}
	}
	return cfg, keep, others
}
