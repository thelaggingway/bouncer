package desktop

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
)

// Remote connects to a server-managed control plane (gwcp --admin-key):
// the window shows the server's own web admin through a loopback proxy that
// adds the stored admin token, and the poller drives the tray and alarms.
type Remote struct{ base }

// StartRemote starts a Remote Client profile.
func StartRemote(p Profile, o Options) (*Remote, error) {
	target, err := url.Parse(p.ServerURL)
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Host == "" {
		return nil, fmt.Errorf("server URL %q: use https://host[:port]", p.ServerURL)
	}
	token, err := adminToken(o.Keys, p.ID)
	if err != nil {
		return nil, err
	}
	r := &Remote{}
	r.profile = p
	r.api = newAdminClient(p.ServerURL, token, o.HTTPClient)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = target.Host
			// The server checks writes by bearer, not by browser origin.
			pr.Out.Header.Del("Origin")
			pr.Out.Header.Del("Referer")
		},
		ModifyResponse: func(resp *http.Response) error {
			// Keep the window on the loopback proxy if the server redirects absolutely.
			if loc, err := resp.Location(); err == nil && loc.Host == target.Host {
				resp.Header.Set("Location", loc.RequestURI())
			}
			return nil
		},
	}
	if r.api.http.Transport != nil {
		rp.Transport = r.api.http.Transport
	}
	if r.ui, err = startUI("", token, rp); err != nil {
		return nil, err
	}
	r.poll = startPoller(p, r.api, o.PollInterval, o.Notify)
	return r, nil
}

// Close stops the UI listener and the poller.
func (r *Remote) Close() error {
	r.base.close()
	return nil
}
