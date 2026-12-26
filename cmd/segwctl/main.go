// Command segwctl talks to the management API of a running segwd.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/registry"
)

const usage = `usage: segwctl [-api ADDRESS] COMMAND
(ADDRESS is host:port or unix:/path; default: /run/segw/api.sock if it exists)

  sessions             list the connected HeNBs
  session IDENTITY     everything about one HeNB
  who INNER-IP         which HeNB has this inner address
  kick IDENTITY        end a session (the HeNB may connect again)
  deny                 show the deny list
  deny IDENTITY        block a HeNB and end its session
  allow IDENTITY       take a HeNB off the deny list
  health               state of segwd
  metrics              all counters
`

// socket is where an installed segwd listens.
const socket = "/run/segw/api.sock"

// defaultAPI is that socket if it exists, else the default of segwd's configuration.
func defaultAPI() string {
	if _, err := os.Stat(socket); err == nil {
		return "unix:" + socket
	}
	return "127.0.0.1:9180"
}

type client struct {
	http *http.Client
	base string
}

func main() {
	addr := flag.String("api", defaultAPI(), "address of the API, or unix:/path")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	c := client{http: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}, base: "http://" + *addr}
	if file, ok := strings.CutPrefix(*addr, "unix:"); ok {
		c.base = "http://segwd"
		c.http.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", file)
		}}
	}
	if err := c.run(flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "segwctl:", err)
		os.Exit(1)
	}
}

func (c client) run(args []string) error {
	var cmd, arg string
	switch len(args) {
	case 1:
		cmd = args[0]
	case 2:
		cmd, arg = args[0], args[1]
	}
	p := url.PathEscape(arg)
	switch {
	case cmd == "sessions" && arg == "":
		return c.sessions()
	case cmd == "session" && arg != "":
		return c.do("GET", "/v1/sessions/"+p)
	case cmd == "who" && arg != "":
		return c.do("GET", "/v1/bindings/"+p)
	case cmd == "kick" && arg != "":
		return c.do("DELETE", "/v1/sessions/"+p)
	case cmd == "deny" && arg == "":
		return c.do("GET", "/v1/deny")
	case cmd == "deny":
		return c.do("PUT", "/v1/deny/"+p)
	case cmd == "allow" && arg != "":
		return c.do("DELETE", "/v1/deny/"+p)
	case cmd == "health" && arg == "":
		return c.do("GET", "/v1/health")
	case cmd == "metrics" && arg == "":
		return c.do("GET", "/metrics")
	}
	flag.Usage()
	os.Exit(2)
	return nil
}

func (c client) get(method, path string) ([]byte, int, error) {
	req, err := http.NewRequest(method, c.base+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return b, resp.StatusCode, err
}

func (c client) do(method, path string) error {
	b, code, err := c.get(method, path)
	if err != nil {
		return err
	}
	var v any
	if json.Unmarshal(b, &v) == nil {
		if m, ok := v.(map[string]any); ok && m["error"] != nil {
			return fmt.Errorf("%v", m["error"])
		}
		b, _ = json.MarshalIndent(v, "", "  ")
		b = append(b, '\n')
	}
	os.Stdout.Write(b)
	if code >= 300 {
		return fmt.Errorf("segwd answered %d", code)
	}
	return nil
}

func (c client) sessions() error {
	b, code, err := c.get("GET", "/v1/sessions")
	if err != nil {
		return err
	}
	var list []registry.Info
	if err := json.Unmarshal(b, &list); err != nil || code != http.StatusOK {
		return fmt.Errorf("segwd answered %d: %s", code, b)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "IDENTITY\tINNER\tOUTER\tNAT\tUP")
	for _, i := range list {
		fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\n", i.Identity, i.InnerIP, i.Outer, i.NAT, time.Since(i.Established).Round(time.Second))
	}
	return w.Flush()
}
