package main

import "testing"

func TestRadioNowAndCommandsMatchTclLogic(t *testing.T) {
	cli := loadCLI(t, "testdata/cli-live.json")
	now, err := nowRadio(cli, "AP0200-5E10-0001")
	if err != nil || now == nil {
		t.Fatal("radio not parsed", err)
	}
	// live: "80  *1/7 (15 dBm)  (100,104,108,112)*" -> channel auto (DCA *), width 80, power auto level 1, 15 dBm
	if now.Ch != "auto" || now.W != "80" || now.P != "auto" || now.Lvl != 1 || now.DBm != 15 {
		t.Fatalf("%+v", now)
	}
	if c := radioCommands(&radioWant{"auto", "80", "auto", "auto"}, now, "AP"); len(c) != 0 {
		t.Fatal("no-op expected", c)
	}
	c := radioCommands(&radioWant{"36", "40", "custom", "9"}, now, "AP")
	want := []string{"ap name AP dot11 5ghz slot 1 channel 36", "ap name AP dot11 5ghz slot 1 channel width 40", "ap name AP dot11 5ghz slot 1 txpower 3"}
	if len(c) != 3 || c[0] != want[0] || c[1] != want[1] || c[2] != want[2] {
		t.Fatal(c)
	}
}

type recAct struct {
	wifi, radio, restart int
	loc                  []bool
}

func (r *recAct) applyWifi(string)    { r.wifi++ }
func (r *recAct) applyRadio(string)   { r.radio++ }
func (r *recAct) saveLastCfg(string)  {}
func (r *recAct) restartAP()          { r.restart++ }
func (r *recAct) locate(on bool)      { r.loc = append(r.loc, on) }
func (r *recAct) logf(string, ...any) {}

func TestReplies(t *testing.T) {
	st := defaultState()
	a := &recAct{}
	typ, again := handleReply([]byte(`{"_type":"setparam","mgmt_cfg":"authkey=AABBCCDDEEFF00112233445566778899\ncfgversion=deadbeef\ninform_url=http://192.168.1.1:8080/inform\n","system_cfg":"radio.2.phyname=wifi1\n"}`), st, a)
	if typ != "setparam" || !again || !st.Adopted || st.AuthKey != "aabbccddeeff00112233445566778899" || st.CfgVersion != "deadbeef" || a.wifi != 1 || a.radio != 1 {
		t.Fatalf("%+v %+v", st, a)
	}
	handleReply([]byte(`{"_type":"cmd","cmd":"set-locate"}`), st, a)
	handleReply([]byte(`{"_type":"cmd","cmd":"unset-locate"}`), st, a)
	handleReply([]byte(`{"_type":"cmd","cmd":"restart"}`), st, a)
	handleReply([]byte(`{"_type":"upgrade","version":"8.9.1.1"}`), st, a)
	if len(a.loc) != 2 || !a.loc[0] || a.loc[1] || st.Locating || a.restart != 1 || fwver(st) != "8.9.1.1" {
		t.Fatalf("%+v %+v", st, a)
	}
	if _, again := handleReply([]byte(`{"_type":"noop","interval":10}`), st, a); again {
		t.Fatal("noop must not resend")
	}
	st.AnonID = "keep"
	handleReply([]byte(`{"_type":"setdefault"}`), st, a)
	if st.Adopted || st.AuthKey != defaultKey || st.AnonID != "keep" {
		t.Fatalf("%+v", st)
	}
}
