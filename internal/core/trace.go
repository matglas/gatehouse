package core

import (
	"log"
	"os"
	"strings"
	"time"
)

// TraceEnabled reports whether GATEHOUSE_TRACE asks for every timing line.
func TraceEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("GATEHOUSE_TRACE"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// TraceDuration logs a slow operation (or every operation when GATEHOUSE_TRACE
// is set). It is intentionally cheap enough to leave in the hot paths.
func TraceDuration(name string, start time.Time) {
	d := time.Since(start)
	if d >= 20*time.Millisecond || TraceEnabled() {
		log.Printf("gatehouse trace: %s %s", name, d.Round(time.Millisecond))
	}
}
