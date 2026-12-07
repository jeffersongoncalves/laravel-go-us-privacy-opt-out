package usprivacyoptout_test

import (
	"encoding/json"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
	optout "github.com/jeffersongoncalves/laravel-go-us-privacy-opt-out"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{usprivacy.New(), optout.New()},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(*web.Request) *web.Response { return web.Text("ok") }).
				Middleware(optout.HonorGlobalPrivacyControl{})
		}},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":                  "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL":             "sqlite::memory:",
		"US_PRIVACY_OPT_OUT_ROUTE": "us-privacy/opt-out",
	}), laraveltest.RefreshDatabase)
}

func rules(code string) *usprivacy.StateRules {
	s, _ := usprivacy.New().State(code)
	return &s
}

func TestLedgerSensitiveRulesAndClaim(t *testing.T) {
	ctx := newApp(t).Context()
	browser := privacy.ForVisitor("abc")
	ann := privacy.NewSubject("User", 1)
	user := privacy.ForUser(ann)
	va, ut, md := rules("VA"), rules("UT"), rules("MD")

	if !must(optout.Allows(ctx, nil, optout.Sale, va)) {
		t.Error("nobody opted out")
	}
	if must(optout.Allows(ctx, &user, optout.SensitiveData, va)) {
		t.Error("opt-in state: consent first")
	}
	if !must(optout.Allows(ctx, &user, optout.SensitiveData, ut)) {
		t.Error("Utah: until they opt out")
	}
	if !must(optout.Allows(ctx, &user, optout.SensitiveData, nil)) {
		t.Error("no state law")
	}

	must(optout.OptIn(ctx, user, optout.SensitiveData, "va", privacy.Details{}))
	if !must(optout.HasConsented(ctx, &user, optout.SensitiveData)) || !must(optout.Allows(ctx, &user, optout.SensitiveData, va)) {
		t.Error("consent given")
	}
	if must(optout.Allows(ctx, &user, optout.SensitiveData, md)) {
		t.Error("Maryland: strictly necessary only")
	}

	must(optout.OptOut(ctx, browser, optout.Sale, "", privacy.Details{}))
	must(optout.OptOut(ctx, browser, optout.SensitiveData, "", privacy.Details{}))
	if must(optout.Allows(ctx, &browser, optout.Sale, va)) {
		t.Error("browser opted out of sale")
	}

	if n := len(must(optout.Claim(ctx, "abc", ann))); n != 2 {
		t.Errorf("claimed %d, the browser decided after the user", n)
	}
	if !must(optout.HasOptedOut(ctx, &user, optout.Sale)) || must(optout.Allows(ctx, &user, optout.SensitiveData, va)) {
		t.Error("consent withdrawn by the claimed opt-out")
	}
	if len(must(optout.Claim(ctx, "abc", ann))) != 0 {
		t.Error("already claimed")
	}
	if len(must(optout.History(ctx, user, ""))) != 3 {
		t.Error("history")
	}
	if h := must(optout.History(ctx, user, optout.SensitiveData)); h[0].State == nil || *h[0].State != "VA" {
		t.Error("state upper-cased")
	}
	if _, err := optout.OptOut(ctx, user, "everything", "", privacy.Details{}); err == nil {
		t.Error("unknown right")
	}

	record := must(model.Query[optout.Record]().First(ctx))
	if model.Delete(ctx, &record) == nil {
		t.Error("append-only")
	}
}

func TestGPCFollowsTheStateLawAndEndpoint(t *testing.T) {
	client := newApp(t)
	client.WithHeader("Sec-GPC", "1").WithHeader("cf-ipcountry", "US").WithHeader("cf-region-code", "VA").
		Get("/").AssertOK()
	colorado := client.WithHeader("Sec-GPC", "1").WithHeader("cf-ipcountry", "US").WithHeader("cf-region-code", "CO")
	if colorado.Get("/").AssertOK().Header.Get("Set-Cookie") == "" {
		t.Error("a new visitor gets an anonymous id")
	}
	colorado.Get("/").AssertOK()

	posted := client.WithHeader("cf-ipcountry", "US").WithHeader("cf-region-code", "TX").
		PostJSON("/us-privacy/opt-out", map[string]any{"right": "profiling", "opted_out": true}).AssertStatus(201)
	var body map[string]any
	if err := json.Unmarshal([]byte(posted.Body), &body); err != nil || body["action"] != "opted_out" || body["state"] != "TX" {
		t.Errorf("body = %v, %v", body, err)
	}
	client.PostJSON("/us-privacy/opt-out", map[string]any{"right": "everything", "opted_out": true}).AssertStatus(422)

	records := must(model.Query[optout.Record]().OrderBy("id").Get(client.Context()))
	if len(records) != 3 || records[0].Right != optout.Sale || records[1].Right != optout.TargetedAdvertising ||
		records[2].Right != optout.Profiling {
		t.Fatalf("records = %+v: Virginia has no GPC rule; Colorado recorded once", records)
	}
	if *records[0].Source != "gpc" || *records[0].State != "CO" || *records[0].AnonymousID != *records[2].AnonymousID {
		t.Errorf("record = %+v", records[0])
	}
}
