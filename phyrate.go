package main

import "strings"

// phyRate returns the 802.11 PHY rate in Mbps for an MCS/NSS/width (short GI), the way UniFi APs report tx/rx rate.
// The 9800 only shows "Current Rate : m11 ss2" for HT/VHT/HE clients.
func phyRate(proto string, mcs, nss, width int) float64 {
	type br struct{ bits, num, den float64 }
	tab := []br{{1, 1, 2}, {2, 1, 2}, {2, 3, 4}, {4, 1, 2}, {4, 3, 4}, {6, 2, 3}, {6, 3, 4}, {6, 5, 6}, {8, 3, 4}, {8, 5, 6}, {10, 3, 4}, {10, 5, 6}}
	if nss < 1 {
		nss = 1
	}
	var nsd map[int]float64
	sym := 3.6 // us, VHT/HT short GI
	switch {
	case strings.Contains(proto, "ax"):
		nsd, sym = map[int]float64{20: 234, 40: 468, 80: 980, 160: 1960}, 13.6
	case strings.Contains(proto, "ac"):
		nsd = map[int]float64{20: 52, 40: 108, 80: 234, 160: 468}
	default: // 11n: MCS index encodes streams
		nsd = map[int]float64{20: 52, 40: 108}
		if mcs > 7 {
			nss, mcs = mcs/8+1, mcs%8
		}
		if width > 40 {
			width = 40
		}
	}
	n, ok := nsd[width]
	if !ok || mcs < 0 || mcs >= len(tab) {
		return 0
	}
	t := tab[mcs]
	return n * t.bits * t.num / t.den * float64(nss) / sym
}
