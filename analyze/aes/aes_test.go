package aes

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPaired(t *testing.T) {
	for _, tt := range []struct {
		key  string
		ivs  []string
		want []string
	}{
		{"added-1f_key", []string{"added-1f_iv", "added-2f_iv", "iv.dat"}, []string{"added-1f_iv"}},
		{"2022_2024-usa-ev6_image_dat_key", []string{"2022-can-ioniq5-v011.007_iv", "2022_2024-usa-ev6_iv"}, []string{"2022_2024-usa-ev6_iv"}},
		{"v2_image_key", []string{"v2_iv", "v2_image_iv"}, []string{"v2_image_iv"}},
		{"key_v2", []string{"iv_v2", "iv_v3"}, []string{"iv_v2"}},
		{"V2_Key", []string{"v2_iv"}, []string{"v2_iv"}},
		{"v2_key", []string{"v2_image_iv", "v22_iv"}, nil},
		{"image", []string{"iv", "x_iv"}, nil},
	} {
		dir := t.TempDir()
		write := func(name, digit string) {
			if err := os.WriteFile(filepath.Join(dir, name+".hex"), []byte(strings.Repeat(digit, 32)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(tt.key, "a")
		for i, iv := range tt.ivs {
			write(iv, string(rune('0'+i)))
		}
		ss, err := LoadSecrets(dir)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range ss {
			if s.Paired {
				got = append(got, s.IVName)
			}
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s with %q: paired with %q, want %q", tt.key, tt.ivs, got, tt.want)
		}
	}
}
