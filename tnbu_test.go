package main

import (
	"bytes"
	"os"
	"testing"
)

func TestDecodeTclPacket(t *testing.T) {
	raw, err := os.ReadFile("testdata/tcl.pkt")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile("testdata/tcl-golden.json")
	got, err := tnbuDecode(raw, "00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d", len(got), len(want))
	}
	if _, err := tnbuDecode(raw, defaultKey); err == nil {
		t.Fatal("wrong key accepted (tag not checked)")
	}
	raw[50] ^= 1
	if _, err := tnbuDecode(raw, "00112233445566778899aabbccddeeff"); err == nil {
		t.Fatal("tampered packet accepted")
	}
}

func TestEncodeRoundTripAndVector(t *testing.T) {
	js, _ := os.ReadFile("testdata/tcl-golden.json")
	pkt, err := tnbuEncode(js, "00112233445566778899aabbccddeeff", "02:00:5e:10:00:01")
	if err != nil {
		t.Fatal(err)
	}
	if string(pkt[:4]) != "TNBU" || pkt[14] != 0 || pkt[15] != 13 {
		t.Fatalf("header %x", pkt[:16])
	}
	back, err := tnbuDecode(pkt, "00112233445566778899aabbccddeeff")
	if err != nil || !bytes.Equal(back, js) {
		t.Fatal("round trip", err)
	}
}
