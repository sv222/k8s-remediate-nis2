package textenc

import (
	"bytes"
	"testing"
	"unicode/utf16"
)

func utf16Bytes(s string, bigEndian bool, bom bool) []byte {
	var out []byte
	put := func(u uint16) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	if bom {
		put(0xFEFF)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		put(u)
	}
	return out
}

func TestDecode(t *testing.T) {
	const text = "[{\"a\": \"café \U0001F600\"}]\r\n"
	cases := []struct {
		name string
		in   []byte
	}{
		{"plain", []byte(text)},
		{"utf8 bom", append([]byte{0xEF, 0xBB, 0xBF}, text...)},
		{"utf16 le bom", utf16Bytes(text, false, true)},
		{"utf16 be bom", utf16Bytes(text, true, true)},
	}
	for _, c := range cases {
		got, err := Decode(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !bytes.Equal(got, []byte(text)) {
			t.Errorf("%s: got %q, want %q", c.name, got, text)
		}
	}
}

func TestDecodeRejectsOddUTF16AndUTF32(t *testing.T) {
	if _, err := Decode([]byte{0xFF, 0xFE, 0x5B}); err == nil {
		t.Error("odd UTF-16 length accepted")
	}
	if _, err := Decode([]byte{0xFF, 0xFE, 0x00, 0x00, 0x5B, 0x00, 0x00, 0x00}); err == nil {
		t.Error("UTF-32 accepted")
	}
	if _, err := Decode([]byte{0x00, 0x00, 0xFE, 0xFF, 0x00, 0x00, 0x00, 0x5B}); err == nil {
		t.Error("UTF-32 BE accepted")
	}
}

func TestDecodeEmpty(t *testing.T) {
	got, err := Decode(nil)
	if err != nil || len(got) != 0 {
		t.Errorf("got %q, %v", got, err)
	}
	got, err = Decode([]byte{0xEF, 0xBB, 0xBF})
	if err != nil || len(got) != 0 {
		t.Errorf("bom only: got %q, %v", got, err)
	}
}
