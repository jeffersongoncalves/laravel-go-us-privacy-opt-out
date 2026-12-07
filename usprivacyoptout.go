// Package usprivacyoptout is US state privacy opt-outs for Laravel for Go: an append-only ledger
// of the consumer's opt-outs of sale, targeted advertising and profiling, and of their consent to
// (or opt-out of) sensitive data processing, for users and anonymous visitors, with the
// consumer's state; Global Privacy Control honored where the state law requires it, through the
// HonorGlobalPrivacyControl middleware; Allows per state rules (laravel-go-us-privacy); an
// optional POST endpoint and claiming a visitor's choices on login.
package usprivacyoptout

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schema"
	"go.laravel.com/web"

	"github.com/jeffersongoncalves/laravel-go-privacy"
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
)

// Cookie holds a visitor's anonymous id.
const Cookie = "us_privacy_opt_out_id"

// Right is what a consumer opts out of.
type Right string

const (
	// Sale of personal data (every state).
	Sale Right = "sale"
	// TargetedAdvertising (every state).
	TargetedAdvertising Right = "targeted_advertising"
	// Profiling in furtherance of decisions with legal or similarly significant effects.
	Profiling Right = "profiling"
	// SensitiveData processing. In the opt-in states an opt-in is the consumer's consent and an
	// opt-out withdraws it; in Utah and Iowa an opt-out is the right to opt out.
	SensitiveData Right = "sensitive_data"
)

// Rights are every right.
var Rights = []Right{Sale, TargetedAdvertising, Profiling, SensitiveData}

// Signalled are the rights a universal opt-out signal (Global Privacy Control) exercises.
var Signalled = []Right{Sale, TargetedAdvertising}

// Actions of a record.
const (
	OptedOut = "opted_out"
	OptedIn  = "opted_in"
)

// ErrUnknownRight is returned for a right that isn't one of Rights.
var ErrUnknownRight = errors.New("usprivacyoptout: unknown right")

// HonorGPC is when Sec-GPC: 1 counts as an opt-out of sale and targeted advertising.
type HonorGPC string

const (
	// Required honors it in the states whose law requires universal opt-out mechanisms, from the
	// date it does.
	Required HonorGPC = "required"
	Always   HonorGPC = "always"
	Never    HonorGPC = "never"
)

// Config is the package config.
type Config struct {
	// StoreRequest (US_PRIVACY_OPT_OUT_STORE_REQUEST, default true) keeps the IP address and user
	// agent with each choice made through a request.
	StoreRequest bool
	// HonorGPC is US_PRIVACY_OPT_OUT_HONOR_GPC: required (default), always or never.
	HonorGPC HonorGPC
	// Route (US_PRIVACY_OPT_OUT_ROUTE) is the path of the POST endpoint; empty = no endpoint.
	Route string
	// UserKind is the privacy.Subject kind of the logged-in user (auth.ID); default User.
	UserKind string
}

// DefaultConfig keeps the request details and honors GPC where required.
func DefaultConfig() Config { return Config{StoreRequest: true, HonorGPC: Required, UserKind: "User"} }

// Package registers the migration and, with a Route, the endpoint. Register usprivacy.New too.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	p := &Package{configure: configure, config: DefaultConfig()}
	for _, c := range configure {
		c(&p.config)
	}
	return p
}

// Register reads US_PRIVACY_OPT_OUT_*, adds the migration, the service and POST <route> (named
// us-privacy.opt-out) when a route is set.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	cfg.StoreRequest = app.Env().Bool("US_PRIVACY_OPT_OUT_STORE_REQUEST", true)
	if honor := HonorGPC(app.Env().String("US_PRIVACY_OPT_OUT_HONOR_GPC", "")); honor == Always || honor == Never {
		cfg.HonorGPC = honor
	}
	cfg.Route = app.Env().String("US_PRIVACY_OPT_OUT_ROUTE", "")
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	app.Migrations(Migrations...)
	if cfg.Route != "" {
		app.Web(func(route *routing.Router, _ *config.Config) {
			route.Post("/"+strings.Trim(cfg.Route, "/"), p.RecordChoice).Name("us-privacy.opt-out")
		})
	}
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Record is one immutable opt-out or opt-in. A new choice is a new row; only ip_address and
// user_agent may change, so a consumer can still be deidentified.
type Record struct {
	ID          int64
	SubjectType *string
	SubjectID   *string
	AnonymousID *string
	Right       Right
	// Action is OptedOut or OptedIn.
	Action string
	// State is the consumer's two-letter state, when known.
	State *string
	// Source is form, gpc, claimed...
	Source    *string
	IPAddress *string `db:"ip_address"`
	UserAgent *string
	Metadata  *db.JSON[map[string]any]
	CreatedAt time.Time
}

func (Record) TableName() string { return "us_privacy_opt_outs" }

// Updating only lets the request details change: record a new choice instead.
func (*Record) Updating(_ context.Context, values db.Values) error {
	for column := range values {
		if column != "ip_address" && column != "user_agent" {
			return privacy.ErrAppendOnly
		}
	}
	return nil
}

// Deleting always fails: deidentify the record instead.
func (*Record) Deleting(context.Context) error { return privacy.ErrAppendOnly }

// IsOptOut reports an opt-out.
func (r Record) IsOptOut() bool { return r.Action == OptedOut }

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func write(ctx context.Context, subject privacy.ConsentSubject, right Right, action, state string, d privacy.Details) (Record, error) {
	if !slices.Contains(Rights, right) {
		return Record{}, fmt.Errorf("%w %q", ErrUnknownRight, right)
	}
	r := Record{Right: right, Action: action, State: opt(strings.ToUpper(state)), Source: opt(d.Source),
		IPAddress: opt(d.IPAddress), UserAgent: opt(d.UserAgent), CreatedAt: date.Now(ctx).UTC()}
	if subject.AnonymousID != "" {
		r.AnonymousID = &subject.AnonymousID
	} else {
		r.SubjectType, r.SubjectID = &subject.User.Kind, &subject.User.ID
	}
	if d.Metadata != nil {
		m := db.NewJSON(d.Metadata)
		r.Metadata = &m
	}
	err := model.Create(ctx, &r)
	return r, err
}

// OptOut records an opt-out. state is the consumer's two-letter state ("" = unknown).
func OptOut(ctx context.Context, subject privacy.ConsentSubject, right Right, state string, d privacy.Details) (Record, error) {
	return write(ctx, subject, right, OptedOut, state, d)
}

// OptIn records that the consumer opts back in or, for sensitive data, gives consent.
func OptIn(ctx context.Context, subject privacy.ConsentSubject, right Right, state string, d privacy.Details) (Record, error) {
	return write(ctx, subject, right, OptedIn, state, d)
}

func ledger(subject privacy.ConsentSubject) *model.Builder[Record] {
	if subject.AnonymousID != "" {
		return model.Query[Record]().WhereEq("anonymous_id", subject.AnonymousID)
	}
	return model.Query[Record]().WhereEq("subject_type", subject.User.Kind).WhereEq("subject_id", subject.User.ID)
}

// Latest is the consumer's latest choice for right, or nil.
func Latest(ctx context.Context, subject privacy.ConsentSubject, right Right) (*Record, error) {
	r, err := ledger(subject).WhereEq("right", right).OrderByDesc("id").First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// History is every choice, oldest first, for one right ("" = all).
func History(ctx context.Context, subject privacy.ConsentSubject, right Right) ([]Record, error) {
	q := ledger(subject)
	if right != "" {
		q = q.WhereEq("right", right)
	}
	return q.OrderBy("id").Get(ctx)
}

// HasOptedOut reports that the consumer's latest choice is an opt-out (false for nil).
func HasOptedOut(ctx context.Context, subject *privacy.ConsentSubject, right Right) (bool, error) {
	if subject == nil {
		return false, nil
	}
	r, err := Latest(ctx, *subject, right)
	return r != nil && r.IsOptOut(), err
}

// HasConsented reports that the consumer's latest choice is an opt-in (for sensitive data:
// consent).
func HasConsented(ctx context.Context, subject *privacy.ConsentSubject, right Right) (bool, error) {
	if subject == nil {
		return false, nil
	}
	r, err := Latest(ctx, *subject, right)
	return r != nil && !r.IsOptOut(), err
}

// Allows reports whether you may process this consumer's data for right under rules (their
// state's law; nil when no state law applies). Sale, targeted advertising and profiling: unless
// they opted out. Sensitive data: with their consent in the opt-in states, unless they opted out
// in Utah and Iowa, and never beyond what is strictly necessary in Maryland.
func Allows(ctx context.Context, subject *privacy.ConsentSubject, right Right, rules *usprivacy.StateRules) (bool, error) {
	if rules != nil && right == SensitiveData {
		switch rules.Sensitive {
		case usprivacy.OptIn:
			return HasConsented(ctx, subject, right)
		case usprivacy.StrictlyNecessary:
			return false, nil
		}
	}
	out, err := HasOptedOut(ctx, subject, right)
	return !out, err
}

// Claim carries a visitor's choices over to the account they log into. For each right the
// visitor's latest choice is copied (source claimed) unless the user already decided after it.
func Claim(ctx context.Context, anonymousID string, user privacy.Subject) ([]Record, error) {
	visitor, err := ledger(privacy.ForVisitor(anonymousID)).OrderByDesc("id").Get(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[Right]bool{}
	var claimed []Record
	for _, r := range visitor {
		if seen[r.Right] {
			continue
		}
		seen[r.Right] = true
		own, err := Latest(ctx, privacy.ForUser(user), r.Right)
		if err != nil {
			return claimed, err
		}
		// A claimed record counts as of the choice it copied.
		if own != nil && decidedAt(own) >= r.ID {
			continue
		}
		metadata := db.NewJSON(map[string]any{"anonymous_id": anonymousID, "claimed_record_id": r.ID})
		copied := Record{SubjectType: &user.Kind, SubjectID: &user.ID, Right: r.Right, Action: r.Action, State: r.State,
			Source: opt("claimed"), IPAddress: r.IPAddress, UserAgent: r.UserAgent, Metadata: &metadata,
			CreatedAt: date.Now(ctx).UTC()}
		if err := model.Create(ctx, &copied); err != nil {
			return claimed, err
		}
		claimed = append(claimed, copied)
	}
	return claimed, nil
}

func decidedAt(r *Record) int64 {
	if r.Source != nil && *r.Source == "claimed" && r.Metadata != nil {
		switch id := r.Metadata.V["claimed_record_id"].(type) {
		case float64:
			return int64(id)
		case int64:
			return id
		}
	}
	return r.ID
}

// ClaimVisitor carries the visitor's choices (from the Cookie) over to user after a login. None
// without the cookie.
func ClaimVisitor(r *web.Request, user privacy.Subject) ([]Record, error) {
	id := r.CookieValue(Cookie)
	if id == "" {
		return nil, nil
	}
	return Claim(r, id, user)
}

// subject is who is asking: the logged-in user or the cookie's visitor (nil for neither).
func (p *Package) subject(r *web.Request) *privacy.ConsentSubject {
	if id := auth.ID(r); id != "" {
		s := privacy.ForUser(privacy.Subject{Kind: p.config.UserKind, ID: id})
		return &s
	}
	if id := r.CookieValue(Cookie); id != "" {
		s := privacy.ForVisitor(id)
		return &s
	}
	return nil
}

// visitor is subject, or a new visitor whose id is returned second for the cookie.
func (p *Package) visitor(r *web.Request) (privacy.ConsentSubject, string) {
	if s := p.subject(r); s != nil {
		return *s, ""
	}
	id := rand.Text()
	return privacy.ForVisitor(id), id
}

func withCookie(res *web.Response, newID string) *web.Response {
	if newID == "" {
		return res
	}
	return res.WithCookie(&http.Cookie{Name: Cookie, Value: newID, Path: "/", MaxAge: int((400 * 24 * time.Hour).Seconds())})
}

func (p *Package) details(r *web.Request, source string) privacy.Details {
	d := privacy.Details{Source: source}
	if p.config.StoreRequest {
		d.IPAddress, d.UserAgent = r.IP(), r.UserAgent()
	}
	return d
}

func rulesFor(r *web.Request) *usprivacy.StateRules {
	rules, ok := usprivacy.From(r).RulesForRequest(r.Request, date.Now(r).UTC())
	if !ok {
		return nil
	}
	return &rules
}

// HonorsSignal reports whether the request carries a Global Privacy Control signal (Sec-GPC: 1)
// you must (or chose to) honor under rules.
func (p *Package) HonorsSignal(r *web.Request, rules *usprivacy.StateRules) bool {
	if strings.TrimSpace(r.Header.Get("Sec-GPC")) != "1" {
		return false
	}
	switch p.config.HonorGPC {
	case Always:
		return true
	case Never:
		return false
	}
	return rules != nil && rules.RequiresUniversalOptOut(date.Now(r).UTC())
}

// AllowsForRequest is Allows for the visitor of a request: the logged-in user or the cookie's
// visitor, the rules of their state, and a Global Privacy Control signal counting as an opt-out
// of sale and targeted advertising wherever it must be honored.
func (p *Package) AllowsForRequest(r *web.Request, right Right) (bool, error) {
	rules := rulesFor(r)
	if slices.Contains(Signalled, right) && p.HonorsSignal(r, rules) {
		return false, nil
	}
	return Allows(r, p.subject(r), right, rules)
}

// HonorGlobalPrivacyControl records a Global Privacy Control signal once, as an opt-out of sale
// and targeted advertising (source gpc) for the user or the visitor sending it, where it must be
// honored.
type HonorGlobalPrivacyControl struct{}

func (HonorGlobalPrivacyControl) Handle(r *web.Request, next web.Next) *web.Response {
	p := From(r)
	if !p.HonorsSignal(r, rulesFor(r)) {
		return next(r)
	}
	subject, newID := p.visitor(r)
	state := usprivacy.From(r).StateFromRequest(r.Request)
	for _, right := range Signalled {
		out, err := HasOptedOut(r, &subject, right)
		if err == nil && !out {
			_, err = OptOut(r, subject, right, state, p.details(r, "gpc"))
		}
		if err != nil {
			return web.Fail(err)
		}
	}
	return withCookie(next(r), newID)
}

// Choice is what your "Your Privacy Choices" links and the sensitive data consent post.
type Choice struct {
	Right    Right `json:"right"`
	OptedOut *bool `json:"opted_out"`
}

// RecordChoice handles POST {"right": "sale" | "targeted_advertising" | "profiling" |
// "sensitive_data", "opted_out": bool}: records the user's or visitor's choice (source form) with
// the state from the request and answers 201 {"right", "action", "state"}. opted_out false on
// sensitive_data gives consent. 422 for a bad body.
func (p *Package) RecordChoice(r *web.Request) *web.Response {
	choice, err := r.JSON[Choice]()
	if err != nil || choice.OptedOut == nil || !slices.Contains(Rights, choice.Right) {
		return web.JSON(map[string]string{"message": `Send {"right": "sale" | "targeted_advertising" | "profiling" | "sensitive_data", "opted_out": bool}.`}).
			WithStatus(http.StatusUnprocessableEntity)
	}
	subject, newID := p.visitor(r)
	record := OptIn
	if *choice.OptedOut {
		record = OptOut
	}
	saved, err := record(r, subject, choice.Right, usprivacy.From(r).StateFromRequest(r.Request), p.details(r, "form"))
	if err != nil {
		return web.Fail(err)
	}
	return withCookie(web.JSON(map[string]any{"right": saved.Right, "action": saved.Action, "state": saved.State}).
		WithStatus(http.StatusCreated), newID)
}

// Migrations creates us_privacy_opt_outs.
var Migrations = []db.Migration{{Name: "2026_12_07_980000_create_us_privacy_opt_outs_table", Run: func(ctx context.Context) error {
	return schema.Create(ctx, "us_privacy_opt_outs", func(t *schema.Blueprint) {
		t.ID()
		// String keys: subjects may use int, UUID or ULID primary keys.
		t.String("subject_type").Nullable()
		t.String("subject_id").Nullable()
		// Visitors without an account (cookie or browser signal).
		t.String("anonymous_id").Length(64).Nullable()
		t.String("right").Length(30)
		t.String("action").Length(10)
		t.String("state").Length(2).Nullable()
		t.String("source").Length(100).Nullable()
		t.String("ip_address").Length(45).Nullable()
		t.Text("user_agent").Nullable()
		t.JSON("metadata").Nullable()
		t.Timestamp("created_at")
		t.Index("subject_type", "subject_id", "right")
		t.Index("anonymous_id", "right")
	})
}}}
