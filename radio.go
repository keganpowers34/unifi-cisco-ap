package main

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// UniFi radio settings -> Cisco 5 GHz slot 1 only (the 2.4 GHz radio is never touched).

type radioWant struct{ Ch, W, PM, DBm string }

var (
	reRadioKey = regexp.MustCompile(`^radio\.([0-9]+)\.(phyname|channel|ieee_mode|txpower_mode|txpower)$`)
	reHT       = regexp.MustCompile(`ht([0-9]+)$`)
	reLvl      = regexp.MustCompile(`([0-9]+)/`)
	reNum      = regexp.MustCompile(`([0-9]+)`)
)

func wantRadio(sc string) *radioWant {
	R := map[string]map[string]string{}
	var order []string
	for _, e := range kvLines(sc) {
		if m := reRadioKey.FindStringSubmatch(e.k); m != nil {
			if R[m[1]] == nil {
				R[m[1]] = map[string]string{}
				order = append(order, m[1])
			}
			R[m[1]][m[2]] = e.v
		}
	}
	for _, i := range order {
		r := R[i]
		if r["phyname"] != "wifi1" {
			continue
		}
		w := &radioWant{Ch: "auto", W: "80", PM: "auto"}
		if v, ok := r["channel"]; ok {
			w.Ch = v
		}
		if m := reHT.FindStringSubmatch(r["ieee_mode"]); m != nil {
			w.W = m[1]
		}
		if v, ok := r["txpower_mode"]; ok {
			w.PM = v
		}
		w.DBm = r["txpower"]
		return w
	}
	return nil
}

type radioCur struct {
	Ch, W, P string
	Lvl, DBm int
}

func nowRadio(r Runner, ap string) (*radioCur, error) {
	s, err := r.Run("show ap dot11 5ghz summary")
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(ap) + ` +\S+ +1 +\S+ +\S+ +([0-9]+) +(\S+) \((-?[0-9]+) dBm\) +(\S+)`)
	m := re.FindStringSubmatch(s)
	if m == nil {
		return nil, nil
	}
	c := &radioCur{W: m[1], DBm: atoi(m[3])}
	c.Lvl = atoi(m1(reLvl, m[2]))
	ch := m1(reNum, m[4])
	c.Ch = ch
	if strings.Contains(m[4], "*") {
		c.Ch = "auto"
	}
	c.P = strconv.Itoa(c.Lvl)
	if strings.HasPrefix(m[2], "*") {
		c.P = "auto"
	}
	return c, nil
}

// radioCommands returns the exec commands needed to make the Cisco match UniFi (empty = already matches).
func radioCommands(want *radioWant, now *radioCur, ap string) []string {
	lvl := "auto"
	switch want.PM {
	case "high":
		lvl = "1"
	case "medium":
		lvl = "3"
	case "low":
		lvl = "5"
	case "custom":
		top := now.DBm + 3*(now.Lvl-1)
		l := 8 // lowest power when UniFi sends custom power without a dBm value
		if d, err := strconv.Atoi(want.DBm); err == nil {
			l = 1 + int(math.Round(float64(top-d)/3.0))
		}
		if l < 1 {
			l = 1
		} else if l > 8 {
			l = 8
		}
		lvl = strconv.Itoa(l)
	}
	base := fmt.Sprintf("ap name %s dot11 5ghz slot 1", ap)
	var out []string
	if want.Ch != now.Ch {
		out = append(out, base+" channel "+want.Ch)
	}
	if want.W != now.W {
		out = append(out, base+" channel width "+want.W)
	}
	if lvl != now.P {
		out = append(out, base+" txpower "+lvl)
	}
	return out
}
