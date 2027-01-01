package transparent

import (
	"testing"

	"adnesia/internal/bypass"
)

func TestPassthroughDecision(t *testing.T) {
	s := New(Options{Bypass: bypass.New([]string{"*.splashtop.com"})})
	cases := map[string]bool{
		"":                     true, // non-TLS on 443, or TLS without a hostname
		"relay1.splashtop.com": true, // passthrough list
		"www.ziprecruiter.com": false,
		"www.youtube.com":      false,
	}
	for sni, want := range cases {
		if got := s.passthrough(sni); got != want {
			t.Errorf("passthrough(%q) = %v, want %v", sni, got, want)
		}
	}
	if New(Options{}).passthrough("x.example") {
		t.Error("without a bypass list, named hosts are intercepted")
	}
}
