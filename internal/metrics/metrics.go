// Package metrics counts things and writes them in the Prometheus text format. It covers
// only what segwd needs: counters with labels, and gauges read at scrape time.
package metrics

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type metric interface{ write(w io.Writer) }

// Registry is a set of metrics.
type Registry struct {
	mu      sync.Mutex
	metrics []metric
}

// Counter only goes up. Each combination of label values is counted separately.
type Counter struct {
	name, help string
	labels     []string
	mu         sync.Mutex
	values     map[string]uint64 // key: the rendered label set
}

// Counter registers a counter.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	c := &Counter{name: name, help: help, labels: labels, values: map[string]uint64{}}
	r.add(c)
	return c
}

func (r *Registry) add(m metric) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.metrics = append(r.metrics, m)
}

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Inc adds one for the given label values, in the order the labels were registered.
func (c *Counter) Inc(values ...string) {
	if len(values) != len(c.labels) {
		panic(fmt.Sprintf("metrics: %s needs %d label values", c.name, len(c.labels)))
	}
	var pairs []string
	for i, v := range values {
		pairs = append(pairs, c.labels[i]+`="`+escaper.Replace(v)+`"`)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.values[strings.Join(pairs, ",")]++
}

// Value returns the count for the given label values; for tests.
func (c *Counter) Value(values ...string) uint64 {
	var pairs []string
	for i, v := range values {
		pairs = append(pairs, c.labels[i]+`="`+escaper.Replace(v)+`"`)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.values[strings.Join(pairs, ",")]
}

func (c *Counter) write(w io.Writer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", c.name, c.help, c.name)
	if len(c.labels) == 0 {
		fmt.Fprintf(w, "%s %d\n", c.name, c.values[""])
		return
	}
	for _, k := range slices.Sorted(maps.Keys(c.values)) {
		fmt.Fprintf(w, "%s{%s} %d\n", c.name, k, c.values[k])
	}
}

type gauge struct {
	name, help string
	f          func() float64
}

// Gauge registers a value that f supplies at scrape time.
func (r *Registry) Gauge(name, help string, f func() float64) { r.add(gauge{name, help, f}) }

func (g gauge) write(w io.Writer) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", g.name, g.help, g.name, g.name,
		strconv.FormatFloat(g.f(), 'g', -1, 64))
}

// Write writes all metrics.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	ms := slices.Clone(r.metrics)
	r.mu.Unlock()
	for _, m := range ms {
		m.write(w)
	}
}
