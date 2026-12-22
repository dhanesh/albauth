package config

import (
	"path/filepath"
	"strings"
	"testing"
)

const oneDomain = "[[domain]]\nname=\"api\"\nbase_url=\"https://api.example.com\"\n"

func TestAnExplicitZeroSizeLimitIsKept(t *testing.T) {
	cfg, err := Parse([]byte(oneDomain+"[settings]\nmax_response_bytes = 0\nmax_saved_response_bytes = 0\n"), "c.toml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Settings.MaxResponseBytes != 0 || cfg.Settings.MaxSavedResponseBytes != 0 {
		t.Fatalf("settings = %+v, want both limits kept at 0", cfg.Settings)
	}
}

func TestUnsetSizeLimitsGetTheirDefaults(t *testing.T) {
	parsed, err := Parse([]byte(oneDomain+"[settings]\nlog_level = \"info\"\n"), "c.toml")
	if err != nil {
		t.Fatal(err)
	}
	missing, err := LoadServing(filepath.Join(t.TempDir(), "none.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*Config{"unset": parsed, "no file": missing} {
		if cfg.Settings.MaxResponseBytes != DefaultMaxResponseBytes ||
			cfg.Settings.MaxSavedResponseBytes != DefaultMaxSavedResponseBytes {
			t.Errorf("%s: settings = %+v", name, cfg.Settings)
		}
	}
}

// The upper bound keeps the size arithmetic far from overflowing.
func TestAnUnusableSizeLimitIsRejected(t *testing.T) {
	for _, key := range []string{"max_response_bytes", "max_saved_response_bytes"} {
		for _, value := range []string{"-1", "9223372036854775807"} {
			_, err := Parse([]byte(oneDomain+"[settings]\n"+key+" = "+value+"\n"), "c.toml")
			if err == nil || !strings.Contains(err.Error(), "settings."+key) {
				t.Errorf("%s = %s: error = %v", key, value, err)
			}
		}
	}
}
