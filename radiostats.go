package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Radio statistics UniFi graphs (channel utilization, radio traffic), from the 9800:
//   show ap name <ap> auto-rf dot11 <band>          -> athstats cu_total/cu_self_rx/cu_self_tx/noise_floor
//   show wireless stats ap name <ap> dot11 <band>   -> radio frame/multicast/retry/drop/error counters
// Per-network byte/packet counters are not exposed by the 9800, so they are built from client counter deltas.

type athStats struct{ Total, RX, TX, Noise int }

type radioCtr struct {
	TxData, RxData, McastTx, McastRx, Retry, Failed, TxDropped, RxErr, Fcs, Decrypt int64
}

var (
	reARSlot  = regexp.MustCompile(`^\s*Slot ID\s*:\s*([0-9]+)`)
	reARNoise = regexp.MustCompile(`^\s*Channel\s+([0-9]+)\s*:\s*(-?[0-9]+) dBm\s*$`)
	reARUtil  = regexp.MustCompile(`^\s*(Receive|Transmit|Channel) Utilization\s*:\s*([0-9]+)%`)
	reRSSlot  = regexp.MustCompile(`Radio statistics for slot-ID:\s*([0-9]+)`)
	reRSKV    = regexp.MustCompile(`^\s*([A-Za-z]+)\s*:\s*([0-9]+)\s*$`)
)

// parseAutoRF reads per-slot utilization and the noise on each radio's primary channel (chans: slot -> channel).
func parseAutoRF(s string, chans map[int]int) map[int]athStats {
	out := map[int]athStats{}
	slot, inNoise, seen := -1, false, false
	cur := athStats{Noise: -95}
	flush := func() {
		if slot >= 0 && seen {
			out[slot] = cur
		}
	}
	for _, l := range strings.Split(s, "\n") {
		if m := reARSlot.FindStringSubmatch(l); m != nil {
			flush()
			slot, seen, inNoise, cur = atoi(m[1]), false, false, athStats{Noise: -95}
			continue
		}
		t := strings.TrimSpace(l)
		switch {
		case t == "Noise Information":
			inNoise = true
			continue
		case strings.HasSuffix(t, "Information") || strings.HasPrefix(t, "Rogue"):
			inNoise = false
		}
		if m := reARNoise.FindStringSubmatch(l); m != nil && inNoise && slot >= 0 && atoi(m[1]) == chans[slot] {
			cur.Noise = atoi(m[2])
		}
		if m := reARUtil.FindStringSubmatch(l); m != nil {
			v := atoi(m[2])
			switch m[1] {
			case "Receive":
				cur.RX = v
			case "Transmit":
				cur.TX = v
			case "Channel":
				cur.Total = v
			}
			seen = true
		}
	}
	flush()
	return out
}

func parseRadioStats(s string) map[int]radioCtr {
	out := map[int]radioCtr{}
	slot := -1
	kv := map[string]int64{}
	flush := func() {
		if slot < 0 {
			return
		}
		out[slot] = radioCtr{TxData: kv["TxDataFrameCount"], RxData: kv["RxDataFrameCount"], McastTx: kv["MulticastTxFrameCnt"],
			McastRx: kv["MulticastRxFrameCnt"], Retry: kv["RetryCount"], Failed: kv["FailedCount"], TxDropped: kv["TxFramesDropped"],
			RxErr: kv["RxErrorFrameCount"], Fcs: kv["FcsErrorCount"], Decrypt: kv["MacDecryptErrorFrameCount"] + kv["WepUndecryptableCount"]}
	}
	for _, l := range strings.Split(s, "\n") {
		if m := reRSSlot.FindStringSubmatch(l); m != nil {
			flush()
			slot, kv = atoi(m[1]), map[string]int64{}
			continue
		}
		if m := reRSKV.FindStringSubmatch(l); m != nil && slot >= 0 {
			n, _ := strconv.ParseInt(m[2], 10, 64)
			kv[m[1]] = n
		}
	}
	flush()
	return out
}

// readRadioStats fills A.Ath and A.Ctr for radios that are up; C (optional) rate-limits the heavier commands.
func readRadioStats(r Runner, ap string, A *apData, C *cache) error {
	A.Ath, A.Ctr = map[int]athStats{}, map[int]radioCtr{}
	if C != nil && !C.statsAt.IsZero() && time.Since(C.statsAt) < 15*time.Second {
		for k, v := range C.ath {
			A.Ath[k] = v
		}
		for k, v := range C.ctr {
			A.Ctr[k] = v
		}
		return nil
	}
	for _, b := range []struct {
		band  string
		slots []int
	}{{"24", []int{0}}, {"5", []int{1, 2}}} {
		up := false
		for _, s := range b.slots {
			if A.Radio[s].Oper == "Up" {
				up = true
			}
		}
		if !up {
			continue
		}
		s, err := r.Run("show ap name " + ap + " auto-rf dot11 " + b.band + "ghz")
		if err != nil {
			return err
		}
		chans := map[int]int{}
		for k, v := range A.Radio {
			chans[k] = v.Channel
		}
		for k, v := range parseAutoRF(s, chans) {
			A.Ath[k] = v
		}
		if s, err = r.Run("show wireless stats ap name " + ap + " dot11 " + b.band + "ghz"); err != nil {
			return err
		}
		for k, v := range parseRadioStats(s) {
			A.Ctr[k] = v
		}
	}
	if C != nil {
		C.statsAt, C.ath, C.ctr = time.Now(), A.Ath, A.Ctr
	}
	return nil
}

// trafficAcc turns per-client counters into monotonic per-network counters (client deltas, kept after clients leave).
type trafficAcc struct {
	last map[string][4]int64
	tot  map[string]*[4]int64
}

func (t *trafficAcc) update(A *apData) {
	if t.last == nil {
		t.last, t.tot = map[string][4]int64{}, map[string]*[4]int64{}
	}
	seen := map[string]bool{}
	for _, c := range A.Clients {
		vk := strconv.Itoa(c.Slot) + "," + c.WID
		ck := c.MAC + "|" + vk
		now := [4]int64{c.RxB, c.TxB, c.RxP, c.TxP}
		if t.tot[vk] == nil {
			t.tot[vk] = &[4]int64{}
		}
		prev, ok := t.last[ck]
		for i := range now {
			d := now[i]
			if ok && now[i] >= prev[i] {
				d = now[i] - prev[i]
			}
			t.tot[vk][i] += d
		}
		t.last[ck] = now
		seen[ck] = true
	}
	for k := range t.last {
		if !seen[k] {
			delete(t.last, k)
		}
	}
	A.VapCtr = map[string][4]int64{}
	for k, v := range t.tot {
		A.VapCtr[k] = *v
	}
}
