package main

// unifiap: the UniFi U6-Pro adapter for the Cisco C9130, running natively on the AP (Cisco IOx, ARM64).
// It reads the AP's state from the 9800 controller over SSH, reports it to the UniFi Network app as a U6-Pro
// (TNBU inform, AES-GCM) and applies UniFi's Wi-Fi/radio settings, locate and restart through the controller.
//
// Control files in IOx appdata (/data/appdata):
//   unifiap.json  controller address, pinned host key, AP name/MAC, user      (required, see unifiap.example.json)
//   unifiap.key   SSH private key for that user                               (required)
//   mode          "live" = report to UniFi; anything else/missing = shadow (build reports, send nothing)
//   STOP          present = idle
//   WIFI_DRY      present = plan Wi-Fi changes only (wifi_plan.txt), never apply
//   state.json    adoption state (authkey, cfgversion, inform URL) - written by the adapter
// Outputs: status.json (every 30 s), shadow.json (shadow mode), last_cfg.txt (UniFi config, secrets removed).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const dataDir = "/data/appdata"

type Config struct {
	Addr, Host, AP, MAC, User, Pin string
	Inform                         string // UniFi inform URL used until the AP is adopted; optional
}

var (
	reName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)
	rePin  = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	reMAC  = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
)

func (c *Config) valid() bool {
	return strings.HasSuffix(c.Addr, ":22") && reName.MatchString(c.Host) && reName.MatchString(c.AP) &&
		reName.MatchString(c.User) && rePin.MatchString(c.Pin) && reMAC.MatchString(c.MAC) &&
		(c.Inform == "" || strings.HasPrefix(c.Inform, "http://"))
}

func loadConfig(dir string) (*Config, ssh.Signer, error) {
	var c Config
	b, err := os.ReadFile(dir + "/unifiap.json")
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(b, &c); err != nil || !c.valid() {
		return nil, nil, errors.New("unifiap.json invalid")
	}
	k, err := os.ReadFile(dir + "/unifiap.key")
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.ParsePrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	if c.Inform != "" {
		informURL = c.Inform
	}
	return &c, signer, nil
}

type adapter struct {
	dir     string
	cfg     *Config
	signer  ssh.Signer
	cli     *cliSession
	cache   cache
	acc     trafficAcc
	st      *State
	stSaved []byte
	mode    string
	http    *http.Client

	mu        sync.Mutex
	logs      []string
	dirty     time.Time
	restarted time.Time
	offline   bool
	lastType  string
	lastCode  int
	interval  string
	// 5-minute counters
	n, fails                   int
	msTotal, msCollect, msPost int64
	reportBytes                int
	t5                         time.Time
	lastErr                    string
	lastReport                 time.Time
}

func (a *adapter) path(n string) string { return a.dir + "/" + n }
func (a *adapter) exists(n string) bool { _, err := os.Stat(a.path(n)); return err == nil }

var reLogSafe = regexp.MustCompile(`[^A-Za-z0-9 .,:()/+=_-]`)

func (a *adapter) logf(f string, args ...any) {
	m := fmt.Sprintf(f, args...)
	a.mu.Lock()
	a.logs = append(a.logs, time.Now().UTC().Format("15:04:05")+" "+m)
	if len(a.logs) > 30 {
		a.logs = a.logs[len(a.logs)-30:]
	}
	a.mu.Unlock()
	fmt.Println(m)
	// mirror to the controller's syslog (one short plain line)
	if a.cli != nil {
		s := reLogSafe.ReplaceAllString(m, " ")
		if len(s) > 200 {
			s = s[:200]
		}
		a.cli.Run("send log 6 UNIFI-APN: " + s)
	}
}

func (a *adapter) writeFile(n string, b []byte) {
	p := a.path(n)
	if os.WriteFile(p+".new", b, 0600) == nil {
		os.Rename(p+".new", p)
	}
}

func (a *adapter) saveStateIfChanged() {
	b, _ := json.Marshal(a.st)
	if !bytes.Equal(b, a.stSaved) {
		if err := saveState(a.path("state.json"), a.st); err != nil {
			a.logf("state save error: %v", err)
			return
		}
		a.stSaved = b
	}
}

// ---- actions on the controller (live mode only)

func (a *adapter) saveLastCfg(sc string) {
	a.writeFile("last_cfg.txt", []byte(stripSecrets(sc)))
	var names strings.Builder
	for _, l := range strings.Split(sc, "\n") {
		if i := strings.Index(l, "="); i > 0 && reSecretLine.MatchString(l) {
			names.WriteString(l[:i] + "=<" + fmt.Sprint(len(l)-i-1) + " chars>\n")
		}
	}
	a.writeFile("last_cfg_secret_keys.txt", []byte(names.String()))
}

func (a *adapter) applyWifi(sc string) {
	plan := wifiPlan(sc)
	sig := planSig(plan)
	if a.exists("WIFI_DRY") {
		var b strings.Builder
		for _, e := range plan {
			fmt.Fprintf(&b, "%s %q %v hidden=%v vlan=%s akm=%v pmf=%s psk_len=%d\n", e.ID, e.SSID, e.Bands, e.Hidden, e.VLAN, e.AKM, e.PMF, len(e.PSK))
		}
		a.writeFile("wifi_plan.txt", []byte(b.String()))
		return
	}
	if sig == a.st.WifiSig {
		return
	}
	cisco, err := ciscoWLANs(a.cli)
	if err != nil {
		a.logf("Wi-Fi: %v", err)
		return
	}
	lines, keep, others := wifiApplyLines(plan, cisco, a.logf)
	if len(keep) == 0 {
		a.logf("Wi-Fi: UniFi sent no usable networks - Cisco WLANs left as they are")
		return
	}
	errs, err := a.cli.Config(lines)
	if err != nil {
		a.logf("Wi-Fi config error: %v", err)
		return
	}
	for _, e := range errs {
		a.logf("Wi-Fi: %s", e)
	}
	now, err := a.cli.Run("show wlan summary")
	if err != nil {
		a.logf("Wi-Fi verify error: %v", err)
		return
	}
	var bad []string
	for _, w := range keep {
		if !regexp.MustCompile(`(?m)^[0-9]+ +` + regexp.QuoteMeta(w) + ` +.* UP `).MatchString(now) {
			bad = append(bad, w)
		}
	}
	if len(bad) > 0 {
		a.logf("Wi-Fi apply incomplete, not UP: %v", bad)
		return
	}
	a.st.WifiSig = sig
	a.cache.invalidate()
	var names []string
	for _, e := range plan {
		names = append(names, fmt.Sprintf("%s (%s)", e.SSID, strings.Join(e.Bands, "+")))
	}
	a.logf("Wi-Fi now broadcasting %s - off %s", strings.Join(names, ", "), strings.Join(others, ", "))
	a.dirty = time.Now()
}

func (a *adapter) applyRadio(sc string) {
	want := wantRadio(sc)
	if want == nil {
		return
	}
	now, err := nowRadio(a.cli, a.cfg.AP)
	if err != nil || now == nil {
		a.logf("radio: could not read the Cisco 5 GHz settings")
		return
	}
	cmds := radioCommands(want, now, a.cfg.AP)
	if len(cmds) == 0 {
		return
	}
	for _, c := range cmds {
		if out, err := a.cli.Run(c); err != nil || strings.Contains(out, "% ") {
			a.logf("radio: %s failed", c)
		}
	}
	a.cache.invalidate()
	time.Sleep(3 * time.Second)
	chk, _ := nowRadio(a.cli, a.cfg.AP)
	if chk != nil {
		a.logf("radio 5GHz: ran %d change(s) - Cisco now channel %s width %s power %s", len(cmds), chk.Ch, chk.W, chk.P)
	}
	a.dirty = time.Now()
}

func (a *adapter) restartAP() {
	if time.Since(a.restarted) < 5*time.Minute {
		a.logf("restart ignored (already restarting)")
		return
	}
	a.restarted = time.Now()
	a.logf("restart requested in UniFi - restarting the Cisco AP")
	a.cli.Run("ap name " + a.cfg.AP + " reset")
}

func (a *adapter) locate(on bool) {
	if on {
		a.cli.Run("ap name " + a.cfg.AP + " led flash start duration 0")
	} else {
		a.cli.Run("ap name " + a.cfg.AP + " led flash stop")
	}
}

// ---- inform

func (a *adapter) post(body []byte) (int, []byte, error) {
	req, err := http.NewRequest("POST", a.st.InformURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-binary")
	req.Header.Set("User-Agent", "AirControl Agent v1.0")
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<22))
	return resp.StatusCode, b, err
}

// round collects, reports and handles the reply; returns true when UniFi wants another report at once.
func (a *adapter) round() (bool, error) {
	t0 := time.Now()
	A, err := collectWith(a.cli, a.cfg.AP, &a.cache)
	if err != nil {
		return false, err
	}
	a.acc.update(A)
	a.msCollect += time.Since(t0).Milliseconds()
	if A.State != "Registered" {
		if !a.offline {
			a.offline = true
			a.logf("Cisco AP not joined (%s) - not reporting until it is back", A.State)
		}
		return false, nil
	}
	if a.offline {
		a.offline = false
		a.logf("Cisco AP joined again - reporting")
	}
	j, err := json.Marshal(buildReport(A, a.st, a.cfg.MAC, a.cfg.AP, time.Now().Unix()))
	if err != nil {
		return false, err
	}
	a.reportBytes = len(j)
	if a.mode != "live" {
		if time.Since(a.lastReport) > time.Minute {
			a.writeFile("shadow.json", j)
			a.lastReport = time.Now()
		}
		return false, nil
	}
	body, err := tnbuEncode(j, a.st.AuthKey, a.cfg.MAC)
	if err != nil {
		return false, err
	}
	t1 := time.Now()
	code, reply, err := a.post(body)
	a.msPost += time.Since(t1).Milliseconds()
	a.lastCode = code
	if err != nil {
		return false, err
	}
	a.lastReport = time.Now()
	if code == 404 && !a.st.Adopted {
		return false, nil
	}
	if code != 200 {
		a.logf("inform HTTP %d", code)
		return false, nil
	}
	txt, err := tnbuDecode(reply, a.st.AuthKey)
	if err != nil {
		if txt, err = tnbuDecode(reply, defaultKey); err != nil {
			return false, fmt.Errorf("reply decode: %w", err)
		}
	}
	var r struct {
		Interval json.Number `json:"interval"`
	}
	json.Unmarshal(txt, &r)
	a.interval = r.Interval.String()
	typ, again := handleReply(txt, a.st, a)
	a.lastType = typ
	a.saveStateIfChanged()
	return again, nil
}

func (a *adapter) status() {
	a.mu.Lock()
	logs := append([]string(nil), a.logs...)
	a.mu.Unlock()
	avg := func(t int64) int64 {
		if a.n == 0 {
			return 0
		}
		return t / int64(a.n)
	}
	b, _ := json.MarshalIndent(map[string]any{
		"utc": time.Now().Unix(), "mode": a.mode, "adopted": a.st.Adopted, "cfgversion": a.st.CfgVersion,
		"inform_url": a.st.InformURL, "last_reply": a.lastType, "http": a.lastCode, "interval": a.interval,
		"rounds_5min": a.n, "errors_5min": a.fails, "avg_ms": avg(a.msTotal), "avg_collect_ms": avg(a.msCollect),
		"avg_post_ms": avg(a.msPost), "report_bytes": a.reportBytes, "last_report_utc": a.lastReport.Unix(),
		"last_error": a.lastErr, "offline": a.offline, "log": logs}, "", " ")
	a.writeFile("status.json", b)
}

func (a *adapter) ensureCLI() error {
	if a.cli != nil {
		return nil
	}
	c, err := dialCLI(a.cfg, a.signer)
	if err != nil {
		return err
	}
	a.cli = c
	return nil
}

func (a *adapter) dropCLI() {
	if a.cli != nil {
		a.cli.Close()
		a.cli = nil
	}
}

func readMode(a *adapter) string {
	b, _ := os.ReadFile(a.path("mode"))
	if strings.TrimSpace(string(b)) == "live" {
		return "live"
	}
	return "shadow"
}

func (a *adapter) loop() {
	a.t5 = time.Now()
	lastStatus := time.Time{}
	backoff := 0
	for {
		start := time.Now()
		if a.exists("STOP") {
			if a.mode != "stopped" {
				a.logf("stopped (STOP present)")
				a.mode = "stopped"
				a.dropCLI()
			}
			a.status()
			time.Sleep(5 * time.Second)
			continue
		}
		if m := readMode(a); m != a.mode {
			if m == "live" {
				a.st = loadState(a.path("state.json"))
				a.stSaved, _ = json.Marshal(a.st)
				if a.st.Adopted {
					// ask UniFi for the full config once per start
					a.st.CfgVersion = "0000000000000000"
				}
			}
			old := a.mode
			a.mode = m
			if err := a.ensureCLI(); err == nil {
				a.logf("informer %s (was %s), adopted=%v", m, old, a.st.Adopted)
			}
		}
		err := a.ensureCLI()
		if err == nil {
			again := true
			for r := 0; again && r < 3 && err == nil; r++ {
				again, err = a.round()
			}
		}
		a.n++
		a.msTotal += time.Since(start).Milliseconds()
		if err != nil {
			a.fails++
			a.lastErr = err.Error()
			fmt.Println("error:", err)
			a.dropCLI()
			if backoff < 6 {
				backoff++
			}
		} else {
			backoff = 0
		}
		if a.mode == "live" && !a.dirty.IsZero() && time.Since(a.dirty) >= 10*time.Second && a.cli != nil {
			a.dirty = time.Time{}
			if out, err := a.cli.Run("write memory"); err != nil || !strings.Contains(out, "[OK]") {
				a.logf("save error")
			} else {
				a.logf("saved to startup-config")
			}
		}
		if time.Since(a.t5) >= 5*time.Minute {
			a.logf("stats 5min: %d reports avg %d ms (collect %d, post %d), errors %d, last reply %s, http %d, %d B",
				a.n, a.msTotal/int64(max(a.n, 1)), a.msCollect/int64(max(a.n, 1)), a.msPost/int64(max(a.n, 1)),
				a.fails, a.lastType, a.lastCode, a.reportBytes)
			a.n, a.fails, a.msTotal, a.msCollect, a.msPost, a.t5 = 0, 0, 0, 0, 0, time.Now()
		}
		if time.Since(lastStatus) >= 30*time.Second {
			a.status()
			lastStatus = time.Now()
		}
		wait := 5*time.Second - time.Since(start)
		if backoff > 0 {
			wait = time.Duration(backoff*5) * time.Second
		}
		time.Sleep(max(wait, 500*time.Millisecond))
	}
}

func run(dir string) error {
	c, signer, err := loadConfig(dir)
	if err != nil {
		return err
	}
	a := &adapter{dir: dir, cfg: c, signer: signer, st: loadState(dir + "/state.json"), mode: "starting",
		http: &http.Client{Timeout: 15 * time.Second}}
	a.loop()
	return nil
}

// selftest: one shadow round against the real controller (no UniFi traffic), plus an empty config-mode round trip.
func selftest(dir string) error {
	c, signer, err := loadConfig(dir)
	if err != nil {
		return err
	}
	t0 := time.Now()
	cli, err := dialCLI(c, signer)
	if err != nil {
		return err
	}
	defer cli.Close()
	tDial := time.Since(t0)
	var C cache
	var acc trafficAcc
	for i := 0; i < 4; i++ {
		t1 := time.Now()
		A, err := collectWith(cli, c.AP, &C)
		if err != nil {
			return err
		}
		acc.update(A)
		j, _ := json.Marshal(buildReport(A, loadState(dir+"/state.json"), c.MAC, c.AP, time.Now().Unix()))
		fmt.Printf("round %d: collect+build %d ms, state=%s, %d WLANs, %d clients, report %d B\n", i+1, time.Since(t1).Milliseconds(), A.State, len(A.WLANs), len(A.Clients), len(j))
		os.WriteFile(dir+"/shadow.json", j, 0600)
	}
	pr := &timedRunner{r: cli}
	collect(pr, c.AP)
	for _, x := range pr.log {
		fmt.Println(x)
	}
	t2 := time.Now()
	errs, err := cli.Config(nil)
	fmt.Printf("dial %d ms; config mode enter/exit %d ms, errors %v %v\n", tDial.Milliseconds(), time.Since(t2).Milliseconds(), errs, err)
	return err
}

func main() {
	dir := dataDir
	if d := os.Getenv("UNIFIAP_DIR"); d != "" {
		dir = d
	}
	if len(os.Args) > 1 && os.Args[1] == "--selftest" {
		if err := selftest(dir); err != nil {
			fmt.Println("selftest:", err)
			os.Exit(1)
		}
		return
	}
	// IOx brings up the container network after the process starts.
	time.Sleep(6 * time.Second)
	for {
		if err := run(dir); err != nil {
			os.WriteFile(dir+"/status.json", []byte(fmt.Sprintf("{\"fatal\":%q}", err.Error())), 0600)
			time.Sleep(30 * time.Second)
		}
	}
}

type timedRunner struct {
	r   Runner
	log []string
}

func (t *timedRunner) Run(c string) (string, error) {
	t0 := time.Now()
	out, err := t.r.Run(c)
	t.log = append(t.log, fmt.Sprintf("%5d ms %6d B  %s", time.Since(t0).Milliseconds(), len(out), c))
	return out, err
}
