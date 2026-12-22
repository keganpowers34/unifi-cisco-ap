package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/golang/snappy"
)

// TNBU inform packet: "TNBU" | version u32 | mac[6] | flags u16 | iv[16] | data_version u32 | data_len u32 | payload
// flags: 0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM. The 40-byte header is the GCM AAD.
const (
	flagEncrypted = 0x01
	flagZlib      = 0x02
	flagSnappy    = 0x04
	flagGCM       = 0x08
)

func macBytes(mac string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(mac, ":", ""))
	if err != nil || len(b) != 6 {
		return nil, errors.New("bad mac")
	}
	return b, nil
}

func gcmFor(keyhex string) (cipher.AEAD, error) {
	k, err := hex.DecodeString(keyhex)
	if err != nil || len(k) != 16 {
		return nil, errors.New("bad key")
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(blk, 16)
}

func tnbuEncode(json []byte, keyhex, mac string) ([]byte, error) {
	g, err := gcmFor(keyhex)
	if err != nil {
		return nil, err
	}
	mb, err := macBytes(mac)
	if err != nil {
		return nil, err
	}
	data := snappy.Encode(nil, json)
	iv := make([]byte, 16)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	hdr := make([]byte, 0, 40)
	hdr = append(hdr, "TNBU"...)
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = append(hdr, mb...)
	hdr = binary.BigEndian.AppendUint16(hdr, flagEncrypted|flagSnappy|flagGCM)
	hdr = append(hdr, iv...)
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(data)+g.Overhead()))
	return g.Seal(hdr, iv, data, hdr), nil
}

func tnbuDecode(raw []byte, keyhex string) ([]byte, error) {
	if len(raw) < 40 || string(raw[:4]) != "TNBU" {
		return nil, errors.New("bad reply magic")
	}
	flags := binary.BigEndian.Uint16(raw[14:16])
	iv := raw[16:32]
	n := int(binary.BigEndian.Uint32(raw[36:40]))
	if n < 16 || 40+n > len(raw) {
		return nil, errors.New("bad reply length")
	}
	if flags&flagGCM == 0 {
		return nil, errors.New("reply not AES-GCM")
	}
	g, err := gcmFor(keyhex)
	if err != nil {
		return nil, err
	}
	out, err := g.Open(nil, iv, raw[40:40+n], raw[:40])
	if err != nil {
		return nil, err
	}
	switch {
	case flags&flagSnappy != 0:
		return snappy.Decode(nil, out)
	case flags&flagZlib != 0:
		zr, err := zlib.NewReader(bytes.NewReader(out))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(io.LimitReader(zr, 1<<22))
	}
	return out, nil
}
