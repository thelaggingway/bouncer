package engine_test

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/thelaggingway/bouncer/internal/engine"
	"github.com/thelaggingway/bouncer/internal/gw"
	"github.com/thelaggingway/bouncer/internal/testkit"
)

func setup(t *testing.T) (*testkit.Kit, *engine.State) {
	k := testkit.New(t)
	return k, engine.NewState(k.Bundle(1), nil, testkit.NodeID, k.NodePub, k.NodePriv)
}

func claims(project string) gw.Claims { return gw.Claims{ID: "t_1", Project: project, Box: "b1"} }

func req(method, target, body, ctype string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	return r
}

func TestSwapAnywhere(t *testing.T) {
	_, st := setup(t)
	r := req("POST", "https://api.github.com/repos/x/gw_ph_GH_TOKEN?token=gw_ph_GH_TOKEN&a=1",
		`{"auth":"gw_ph_GH_TOKEN"}`, "application/json")
	r.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	r.Header.Set("X-Api-Key", "gw_ph_GH_TOKEN")
	r.Header.Set("Accept-Encoding", "gzip")
	res := st.Prepare(r, claims(testkit.ProjectMain), "api.github.com")
	if res.Kind != "swap" || len(res.Used) != 1 || len(res.Stray) != 0 {
		t.Fatalf("result = %+v", res)
	}
	body, _ := io.ReadAll(r.Body)
	for what, got := range map[string]string{
		"authorization": r.Header.Get("Authorization"), "custom header": r.Header.Get("X-Api-Key"),
		"path": r.URL.Path, "query": r.URL.RawQuery, "body": string(body),
	} {
		if !strings.Contains(got, testkit.GHToken) || strings.Contains(got, "gw_ph_") {
			t.Errorf("%s not swapped: %q", what, got)
		}
	}
	if r.ContentLength != int64(len(body)) {
		t.Errorf("content length %d, body %d", r.ContentLength, len(body))
	}
	if r.Header.Get("Accept-Encoding") != "" {
		t.Error("Accept-Encoding kept: the response could not be scrubbed")
	}
}

func TestGitBasicAuth(t *testing.T) {
	_, st := setup(t)
	r := req("GET", "https://github.com/o/r.git/info/refs?service=git-upload-pack", "", "")
	r.SetBasicAuth("x-access-token", "gw_ph_GH_TOKEN")
	if res := st.Prepare(r, claims(testkit.ProjectMain), "github.com"); res.Kind != "swap" {
		t.Fatalf("result = %+v", res)
	}
	user, pass, ok := r.BasicAuth()
	if !ok || user != "x-access-token" || pass != testkit.GHToken {
		t.Fatalf("basic auth = %q %q %v", user, "…", ok)
	}
}

func TestFormatPreservingPrefixes(t *testing.T) {
	_, st := setup(t)
	for host, tc := range map[string]struct{ ph, real string }{
		"api.billing.test": {"sk_live_gwph_BILLING_API_KEY", testkit.BillingKey},
		"x.training.test":  {"trn-gwph_TRAINING_API_KEY", testkit.TrainingKey},
		"training.test":    {"trn-gwph_TRAINING_API_KEY", testkit.TrainingKey},
	} {
		r := req("GET", "https://"+host+"/v1", "", "")
		r.Header.Set("Authorization", "Bearer "+tc.ph)
		res := st.Prepare(r, claims(testkit.ProjectMain), host)
		if res.Kind != "swap" || r.Header.Get("Authorization") != "Bearer "+tc.real {
			t.Errorf("%s: %+v", host, res)
		}
	}
}

func TestACLAndStray(t *testing.T) {
	_, st := setup(t)
	cases := []struct {
		name, project, host, header string
		stray                       []string
	}{
		{"placeholder to a host it is not for", testkit.ProjectMain, "evilgithub.com", "gw_ph_GH_TOKEN", []string{"GH_TOKEN"}},
		{"lookalike suffix host", testkit.ProjectMain, "api.github.com.evil.net", "gw_ph_GH_TOKEN", []string{"GH_TOKEN"}},
		{"secret not granted to project", testkit.ProjectMain, "api.notes.test", "gw_ph_NOTES_API_TOKEN", []string{"NOTES_API_TOKEN"}},
		{"other project cannot use GH_TOKEN", testkit.ProjectOther, "api.github.com", "gw_ph_GH_TOKEN", []string{"GH_TOKEN"}},
		{"unknown name", testkit.ProjectMain, "api.github.com", "gw_ph_NOPE_KEY", []string{"NOPE_KEY"}},
	}
	for _, tc := range cases {
		r := req("GET", "https://"+tc.host+"/", "", "")
		r.Header.Set("Authorization", "Bearer "+tc.header)
		res := st.Prepare(r, claims(tc.project), tc.host)
		if res.Kind != "pass" || res.Status != 0 || strings.Join(res.Stray, ",") != strings.Join(tc.stray, ",") {
			t.Errorf("%s: %+v", tc.name, res)
		}
		if r.Header.Get("Authorization") != "Bearer "+tc.header {
			t.Errorf("%s: header changed to a real value", tc.name)
		}
	}
}

func TestLeakCanaryMethod(t *testing.T) {
	_, st := setup(t)
	check := func(name string, r *http.Request, host, kind string) {
		t.Helper()
		res := st.Prepare(r, claims(testkit.ProjectMain), host)
		if res.Kind != kind || res.Status != http.StatusForbidden {
			t.Errorf("%s: %+v", name, res)
		}
	}
	r := req("POST", "https://api.github.com/x", `{"t":"`+testkit.GHToken+`"}`, "application/json")
	check("real value in body", r, "api.github.com", "leak")
	r = req("GET", "https://example.org/", "", "")
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:"+testkit.NotesToken)))
	check("real value inside basic auth, any host", r, "example.org", "leak")
	r = req("GET", "https://api.github.com/", "", "")
	r.Header.Set("Authorization", "token gw_ph_CANARY_GH")
	check("canary placeholder", r, "api.github.com", "canary")
	r = req("GET", "https://elsewhere.test/?k="+testkit.CanaryValue, "", "")
	check("canary value", r, "elsewhere.test", "canary")
	r = req("DELETE", "https://api.billing.test/thing", "", "")
	r.Header.Set("Authorization", "Bearer sk_live_gwph_BILLING_API_KEY")
	check("method not allowed for secret", r, "api.billing.test", "denied")
}

func TestUnswappableBodiesStreamThrough(t *testing.T) {
	_, st := setup(t)
	r := req("POST", "https://api.github.com/up", "gw_ph_GH_TOKEN", "application/octet-stream")
	st.Prepare(r, claims(testkit.ProjectMain), "api.github.com")
	if b, _ := io.ReadAll(r.Body); string(b) != "gw_ph_GH_TOKEN" {
		t.Errorf("binary body was rewritten: %q", b)
	}
	big := strings.Repeat("a", engine.MaxBody) + "gw_ph_GH_TOKEN"
	r = req("POST", "https://api.github.com/up", big, "text/plain")
	r.ContentLength = -1 // chunked
	st.Prepare(r, claims(testkit.ProjectMain), "api.github.com")
	if b, _ := io.ReadAll(r.Body); string(b) != big {
		t.Errorf("oversized chunked body lost bytes: %d vs %d", len(b), len(big))
	}
}

func TestAuthenticateRevocation(t *testing.T) {
	k, st := setup(t)
	tok, c := k.Token(testkit.ProjectMain, "box-a", time.Hour)
	if _, err := st.Authenticate(tok, time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, rev := range map[string]*gw.Revocations{
		"token":   {Seq: 1, Tokens: map[string]int64{c.ID: c.Expires}},
		"box":     {Seq: 1, Boxes: []string{"project-a/box-a"}},
		"project": {Seq: 1, Projects: []string{"project-a"}},
	} {
		if _, err := st.WithRevocations(rev).Authenticate(tok, time.Now()); err == nil {
			t.Errorf("revoked %s still authenticates", name)
		}
	}
	other := st.WithRevocations(&gw.Revocations{Seq: 1, Boxes: []string{"project-a/box-b"}})
	if _, err := other.Authenticate(tok, time.Now()); err != nil {
		t.Errorf("revoking another box affected this one: %v", err)
	}
	rs := st.WithRevocations(&gw.Revocations{Seq: 1, Secrets: []string{"GH_TOKEN"}})
	r := req("GET", "https://api.github.com/", "", "")
	r.Header.Set("Authorization", "Bearer gw_ph_GH_TOKEN")
	if res := rs.Prepare(r, c, "api.github.com"); res.Kind != "pass" || len(res.Stray) != 1 {
		t.Errorf("revoked secret still swapped: %+v", res)
	}
}

func TestScrubStreaming(t *testing.T) {
	_, st := setup(t)
	text := "before " + testkit.GHToken + " middle " + testkit.TrainingKey + " end " + testkit.GHToken[:6]
	resp := &http.Response{Header: http.Header{"X-Echo": {testkit.GHToken}},
		Body: io.NopCloser(iotest.OneByteReader(strings.NewReader(text)))}
	if !st.Scrubber().Response(resp) {
		t.Fatal("body not wrapped")
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := "before gw_ph_GH_TOKEN middle trn-gwph_TRAINING_API_KEY end " + testkit.GHToken[:6]
	if string(got) != want {
		t.Fatalf("scrubbed one byte at a time:\n got %q\nwant %q", got, want)
	}
	if resp.Header.Get("X-Echo") != "gw_ph_GH_TOKEN" {
		t.Error("header not scrubbed")
	}
	gz := &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(strings.NewReader("x"))}
	if st.Scrubber().Response(gz) {
		t.Error("compressed body wrapped; it cannot be scrubbed and must stream untouched")
	}
}

func TestInterceptAndReverseTarget(t *testing.T) {
	_, st := setup(t)
	for hp, want := range map[[2]string]bool{
		{"api.github.com", "443"}: true, {"x.training.test", "443"}: true, {"api.github.com", "22"}: false,
		{"plain.example.com", "443"}: false, {"evilgithub.com", "443"}: false,
	} {
		if st.Intercept(hp[0], hp[1]) != want {
			t.Errorf("Intercept(%s:%s) != %v", hp[0], hp[1], want)
		}
	}
	if u, err := st.ReverseTarget(testkit.ProjectMain, "GH_TOKEN"); err != nil || u.String() != "https://api.github.com" {
		t.Errorf("GH_TOKEN target %v %v", u, err)
	}
	for _, tc := range [][2]string{{testkit.ProjectMain, "NOTES_API_TOKEN"}, {testkit.ProjectMain, "CANARY_GH"},
		{testkit.ProjectMain, "TRAINING_API_KEY"}, {"nope", "GH_TOKEN"}} {
		if _, err := st.ReverseTarget(tc[0], tc[1]); err == nil {
			t.Errorf("ReverseTarget(%s, %s) allowed", tc[0], tc[1])
		}
	}
}

func TestEncodedForms(t *testing.T) {
	k := testkit.New(t)
	b := k.Bundle(1)
	const odd = "ab+cd/ef\"gh=ij0123456789" // fake key with characters that need encoding
	sealed, _ := gw.Seal([]byte(odd), k.NodePub)
	b.Secrets = append(b.Secrets, gw.Secret{Name: "ODD_KEY", Hosts: []string{"odd.test"}, Sealed: map[string][]byte{testkit.NodeID: sealed}})
	b.Projects[0].Secrets = append(b.Projects[0].Secrets, "ODD_KEY")
	st := engine.NewState(b, nil, testkit.NodeID, k.NodePub, k.NodePriv)
	r := req("POST", "https://odd.test/", "key=gw_ph_ODD_KEY&x=1", "application/x-www-form-urlencoded")
	st.Prepare(r, claims(testkit.ProjectMain), "odd.test")
	r.ParseForm()
	if r.PostForm.Get("key") != odd {
		t.Errorf("form value = %q", r.PostForm.Get("key"))
	}
	r = req("POST", "https://odd.test/", `{"key":"gw_ph_ODD_KEY"}`, "application/json")
	st.Prepare(r, claims(testkit.ProjectMain), "odd.test")
	var got map[string]string
	if err := json.NewDecoder(r.Body).Decode(&got); err != nil || got["key"] != odd {
		t.Errorf("json value = %q, %v", got["key"], err)
	}
	echo := "q=" + url.QueryEscape(odd) + " j=" + string(must(json.Marshal(odd)))
	resp := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader(echo))}
	st.Scrubber().Response(resp)
	out, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(out), "ab") {
		t.Errorf("encoded echo not scrubbed: %q", out)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// TestScrubBase64Echo: an upstream that echoes credentials inside base64
// (httpbin's /headers echoes "Authorization: Basic …") must not hand the real
// value back. Each case is a way the value can sit in base64.
func TestScrubBase64Echo(t *testing.T) {
	_, st := setup(t)
	sc := st.Scrubber()
	tok := testkit.GHToken
	cases := map[string]string{
		"basic header":        "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok)),
		"raw std":             base64.StdEncoding.EncodeToString([]byte(tok)),
		"raw unpadded url":    base64.RawURLEncoding.EncodeToString([]byte(tok)),
		"inside json":         `{"auth":"` + base64.StdEncoding.EncodeToString([]byte(`{"k":"`+tok+`"}`)) + `"}`,
		"shifted 1 in blob":   base64.StdEncoding.EncodeToString([]byte("a" + tok + "zz")),
		"shifted 2 in blob":   base64.StdEncoding.EncodeToString([]byte("ab" + tok + "z")),
		"line-wrapped (MIME)": wrap(base64.StdEncoding.EncodeToString([]byte("prefix-bytes:"+tok+":suffix-bytes")), 16),
	}
	for name, in := range cases {
		out := sc.String(in)
		if leaks(out, tok) {
			t.Errorf("%s: real value recoverable from %q", name, out)
		}
	}
	// A Basic echo stays a valid header that decodes to the placeholder.
	out := sc.String(cases["basic header"])
	dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(out, "Basic "))
	if err != nil || string(dec) != "x-access-token:gw_ph_GH_TOKEN" {
		t.Errorf("basic echo became %q (%v)", dec, err)
	}
	// Unrelated base64 passes through unchanged.
	plain := base64.StdEncoding.EncodeToString([]byte("nothing secret in here at all"))
	if sc.String(plain) != plain {
		t.Error("unrelated base64 was altered")
	}
	// Streaming: the base64 echo split one byte at a time still scrubs.
	resp := &http.Response{Header: http.Header{}, Body: io.NopCloser(iotest.OneByteReader(strings.NewReader(
		`{"Authorization": "` + cases["basic header"] + `"}`)))}
	sc.Response(resp)
	got, _ := io.ReadAll(resp.Body)
	if leaks(string(got), tok) || !strings.Contains(string(got), base64.StdEncoding.EncodeToString([]byte("x-access-token:gw_ph_GH_TOKEN"))) {
		t.Errorf("streamed basic echo: %q", got)
	}
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\r\n")
		s = s[n:]
	}
	return b.String() + s
}

// leaks reports whether v is recoverable from out: present raw, or inside
// any decodable base64 run, newlines removed.
func leaks(out, v string) bool {
	flat := strings.NewReplacer("\r", "", "\n", "").Replace(out)
	if strings.Contains(flat, v) {
		return true
	}
	for _, tok := range regexp.MustCompile(`[A-Za-z0-9+/_=-]{8,}`).FindAllString(flat, -1) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			for cut := range 4 { // try every alignment
				if cut >= len(tok) {
					break
				}
				t := strings.TrimRight(tok[cut:], "=")
				t = t[:len(t)/4*4]
				if dec, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(t)); err == nil && strings.Contains(string(dec), v) {
					return true
				}
				_ = enc
			}
		}
	}
	return false
}
