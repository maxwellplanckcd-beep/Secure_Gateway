package metrics

import (
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	var r Registry
	c := r.Counter("segw_auth_total", "Results.", "result")
	r.Counter("segw_plain_total", "No labels.").Inc()
	r.Gauge("segw_up", "Up.", func() float64 { return 1 })
	c.Inc("ok")
	c.Inc("ok")
	c.Inc("a\"b\\c\nd")
	var b strings.Builder
	r.Write(&b)
	want := "# HELP segw_auth_total Results.\n# TYPE segw_auth_total counter\n" +
		"segw_auth_total{result=\"a\\\"b\\\\c\\nd\"} 1\nsegw_auth_total{result=\"ok\"} 2\n" +
		"# HELP segw_plain_total No labels.\n# TYPE segw_plain_total counter\nsegw_plain_total 1\n" +
		"# HELP segw_up Up.\n# TYPE segw_up gauge\nsegw_up 1\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	if c.Value("ok") != 2 {
		t.Error("Value")
	}
}
