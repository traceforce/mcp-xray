package configscan

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTokenAnalyzerTruncatesDescriptionOnRuneBoundary(t *testing.T) {
	a, err := NewTokenAnalyzer()
	if err != nil {
		t.Fatal(err)
	}
	const marker = "Original tool description: "
	prefix := "delete files "
	tests := []struct {
		name string
		pad  string
		want int
	}{
		{"ascii over limit", strings.Repeat("a", 1500), 1000},
		{"cjk rune straddles limit", "日本語", 999},
		{"emoji rune straddles limit", "🚀🚀", 998},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filler := 0
			switch tt.want {
			case 1000:
				filler = 0
			default:
				filler = tt.want - len(prefix)
			}
			desc := prefix + strings.Repeat("a", filler) + tt.pad
			findings, err := a.AnalyzeTool(context.Background(), desc, "t", "srv", "mcp.json")
			if err != nil {
				t.Fatal(err)
			}
			var msg string
			for _, f := range findings {
				if i := strings.Index(f.Message, marker); i >= 0 {
					msg = f.Message[i+len(marker):]
					break
				}
			}
			if msg == "" {
				t.Fatal("no finding carried a description")
			}
			if !utf8.ValidString(msg) {
				t.Fatalf("invalid UTF-8 in message: tail %q", msg[len(msg)-4:])
			}
			if len(msg) != tt.want {
				t.Fatalf("len = %d, want %d", len(msg), tt.want)
			}
		})
	}
}
