![Laravel Go US Privacy Opt-Out](banners/laravel-go-us-privacy-opt-out.png)

# Laravel Go US Privacy Opt-Out

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-us-privacy-opt-out?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy-opt-out/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-us-privacy-opt-out/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-us-privacy-opt-out/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-us-privacy-opt-out?style=flat-square)](LICENSE.md)

US state privacy opt-outs for [Laravel for Go](https://go.laravel.com): an append-only ledger of the consumer's opt-outs of sale, targeted advertising and profiling, and of their consent to (or opt-out of) sensitive data processing, for users and anonymous visitors, with the consumer's state; Global Privacy Control honored where the state law requires it; `Allows` per state rules from [laravel-go-us-privacy](https://github.com/jeffersongoncalves/laravel-go-us-privacy); an optional `POST` endpoint and claiming a visitor's choices on login.

Go port of [jeffersongoncalves/laravel-us-privacy-opt-out](https://github.com/jeffersongoncalves/laravel-us-privacy-opt-out).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-us-privacy-opt-out
```

Register it next to `usprivacy.New` (the state rules and the visitor's state come from there). It adds the `us_privacy_opt_outs` migration.

```go
import (
	usprivacy "github.com/jeffersongoncalves/laravel-go-us-privacy"
	optout "github.com/jeffersongoncalves/laravel-go-us-privacy-opt-out"
)

laravel.Options{
	Packages: []laravel.Package{usprivacy.New(), optout.New()},
	Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
		route.Get("/", home).Middleware(optout.HonorGlobalPrivacyControl{})
	}},
}
```

| Env | Default | |
|---|---|---|
| `US_PRIVACY_OPT_OUT_ROUTE` | (none) | Path of the `POST` endpoint, such as `us-privacy/opt-out` |
| `US_PRIVACY_OPT_OUT_HONOR_GPC` | `required` | `required` (where the state law says so), `always` or `never` |
| `US_PRIVACY_OPT_OUT_STORE_REQUEST` | `true` | Keep the IP address and user agent with each choice |

## Usage

```go
user := privacy.ForUser(privacy.NewSubject("User", 1))
optout.OptOut(ctx, user, optout.Sale, "CO", privacy.Details{Source: "settings"})
optout.OptIn(ctx, user, optout.SensitiveData, "VA", privacy.Details{}) // consent
optout.HasOptedOut(ctx, &user, optout.Sale)
optout.Allows(ctx, &user, optout.SensitiveData, &rules) // per the state's sensitive data rule
optout.History(ctx, user, "")
optout.ClaimVisitor(r, privacy.NewSubject("User", 1)) // after a login

optout.From(r).AllowsForRequest(r, optout.TargetedAdvertising) // user/visitor, state, GPC
```

`HonorGlobalPrivacyControl` records a `Sec-GPC: 1` signal once as an opt-out of sale and targeted advertising (source `gpc`), for the logged-in user or the visitor of the `us_privacy_opt_out_id` cookie (set when missing), in the states that require it from the date they do.

The endpoint takes `{"right": "sale" | "targeted_advertising" | "profiling" | "sensitive_data", "opted_out": bool}` and answers `201 {"right", "action", "state"}`; `opted_out: false` on `sensitive_data` gives consent; `422` for a bad body.

Errors come back as `error` (unknown right, query errors); records are append-only (`privacy.ErrAppendOnly` on update or delete, except the request details).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
