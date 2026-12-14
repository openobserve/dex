# dex - A federated OpenID Connect provider

![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/dexidp/dex/ci.yaml?style=flat-square&branch=master)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/dexidp/dex/badge?style=flat-square)](https://api.securityscorecards.dev/projects/github.com/dexidp/dex)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12566/badge)](https://www.bestpractices.dev/projects/12566)
[![Go Report Card](https://goreportcard.com/badge/github.com/dexidp/dex?style=flat-square)](https://goreportcard.com/report/github.com/dexidp/dex)
[![LFX Health Score](https://insights.linuxfoundation.org/api/badge/health-score?project=dex)](https://insights.linuxfoundation.org/project/dex/contributors)

![logo](docs/logos/dex-horizontal-color.png)

Dex is an identity service that uses [OpenID Connect][openid-connect] to drive authentication for other apps.

Dex acts as a portal to other identity providers through ["connectors."](#connectors) This lets dex defer authentication to LDAP servers, SAML providers, or established identity providers like GitHub, Google, and Active Directory. Clients write their authentication logic once to talk to dex, then dex handles the protocols for a given backend.

## ID Tokens

ID Tokens are an OAuth2 extension introduced by OpenID Connect and dex's primary feature. ID Tokens are [JSON Web Tokens][jwt-io] (JWTs) signed by dex and returned as part of the OAuth2 response that attests to the end user's identity. An example JWT might look like:

```
eyJhbGciOiJSUzI1NiIsImtpZCI6IjlkNDQ3NDFmNzczYjkzOGNmNjVkZDMyNjY4NWI4NjE4MGMzMjRkOTkifQ.eyJpc3MiOiJodHRwOi8vMTI3LjAuMC4xOjU1NTYvZGV4Iiwic3ViIjoiQ2djeU16UXlOelE1RWdabmFYUm9kV0kiLCJhdWQiOiJleGFtcGxlLWFwcCIsImV4cCI6MTQ5Mjg4MjA0MiwiaWF0IjoxNDkyNzk1NjQyLCJhdF9oYXNoIjoiYmk5NmdPWFpTaHZsV1l0YWw5RXFpdyIsImVtYWlsIjoiZXJpYy5jaGlhbmdAY29yZW9zLmNvbSIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJncm91cHMiOlsiYWRtaW5zIiwiZGV2ZWxvcGVycyJdLCJuYW1lIjoiRXJpYyBDaGlhbmcifQ.OhROPq_0eP-zsQRjg87KZ4wGkjiQGnTi5QuG877AdJDb3R2ZCOk2Vkf5SdP8cPyb3VMqL32G4hLDayniiv8f1_ZXAde0sKrayfQ10XAXFgZl_P1yilkLdknxn6nbhDRVllpWcB12ki9vmAxklAr0B1C4kr5nI3-BZLrFcUR5sQbxwJj4oW1OuG6jJCNGHXGNTBTNEaM28eD-9nhfBeuBTzzO7BKwPsojjj4C9ogU4JQhGvm_l4yfVi0boSx8c0FX3JsiB0yLa1ZdJVWVl9m90XmbWRSD85pNDQHcWZP9hR6CMgbvGkZsgjG32qeRwUL_eNkNowSBNWLrGNPoON1gMg
```

ID Tokens contains standard claims assert which client app logged the user in, when the token expires, and the identity of the user.

```json
{
  "iss": "http://127.0.0.1:5556/dex",
  "sub": "CgcyMzQyNzQ5EgZnaXRodWI",
  "aud": "example-app",
  "exp": 1492882042,
  "iat": 1492795642,
  "at_hash": "bi96gOXZShvlWYtal9Eqiw",
  "email": "jane.doe@coreos.com",
  "email_verified": true,
  "groups": [
    "admins",
    "developers"
  ],
  "name": "Jane Doe"
}
```

Because these tokens are signed by dex and [contain standard-based claims][standard-claims] other services can consume them as service-to-service credentials. Systems that can already consume OpenID Connect ID Tokens issued by dex include:

* [Kubernetes][kubernetes]
* [AWS STS][aws-sts]

For details on how to request or validate an ID Token, see [_"Writing apps that use dex"_](https://dexidp.io/docs/using-dex/).

## Kubernetes and Dex

Dex runs natively on top of any Kubernetes cluster using Custom Resource Definitions and can drive API server authentication through the OpenID Connect plugin. Clients, such as [`kubelogin`](https://github.com/int128/kubelogin) and `kubectl`, can act on behalf of users who can login to the cluster through any identity provider dex supports.

* More docs for running dex as a Kubernetes authenticator can be found [here](https://dexidp.io/docs/guides/kubernetes/).
* You can find more about companies and projects which use dex, [here](./ADOPTERS.md).

## Connectors

When a user logs in through dex, the user's identity is usually stored in another user-management system: a LDAP directory, a GitHub org, etc. Dex acts as a shim between a client app and the upstream identity provider. The client only needs to understand OpenID Connect to query dex, while dex implements an array of protocols for querying other user-management systems.

![](docs/img/dex-flow.png)

A "connector" is a strategy used by dex for authenticating a user against another identity provider. Dex implements connectors that target specific platforms such as GitHub, LinkedIn, and Microsoft as well as established protocols like LDAP and SAML.

Depending on the connectors limitations in protocols can prevent dex from issuing [refresh tokens][scopes] or returning [group membership][scopes] claims. For example, because SAML doesn't provide a non-interactive way to refresh assertions, if a user logs in through the SAML connector dex won't issue a refresh token to its client. Refresh token support is required for clients that require offline access, such as `kubectl`.

Dex implements the following connectors:

| Name | supports refresh tokens | supports groups claim | supports preferred_username claim | status | notes |
| ---- | ----------------------- | --------------------- | --------------------------------- | ------ | ----- |
| [LDAP](https://dexidp.io/docs/connectors/ldap/) | yes | yes | yes | stable | |
| [GitHub](https://dexidp.io/docs/connectors/github/) | yes | yes | yes | stable | |
| [SAML 2.0](https://dexidp.io/docs/connectors/saml/) | no | yes | no | stable | WARNING: Unmaintained and likely vulnerable to auth bypasses ([#1884](https://github.com/dexidp/dex/discussions/1884)) |
| [GitLab](https://dexidp.io/docs/connectors/gitlab/) | yes | yes | yes | beta | |
| [OpenID Connect](https://dexidp.io/docs/connectors/oidc/) | yes | yes | yes | beta | Includes Salesforce, Azure, etc. |
| [OAuth 2.0](https://dexidp.io/docs/connectors/oauth/) | no | yes | yes | alpha | |
| [Google](https://dexidp.io/docs/connectors/google/) | yes | yes | yes | alpha | |
| [LinkedIn](https://dexidp.io/docs/connectors/linkedin/) | yes | no | no | beta | |
| [Microsoft](https://dexidp.io/docs/connectors/microsoft/) | yes | yes | no | beta | |
| [AuthProxy](https://dexidp.io/docs/connectors/authproxy/) | no | yes | no | alpha | Authentication proxies such as Apache2 mod_auth, etc. |
| [Bitbucket Cloud](https://dexidp.io/docs/connectors/bitbucketcloud/) | yes | yes | no | alpha | |
| [OpenShift](https://dexidp.io/docs/connectors/openshift/) | yes | yes | no | alpha | |
| [Atlassian Crowd](https://dexidp.io/docs/connectors/atlassian-crowd/) | yes | yes | yes * | beta | preferred_username claim must be configured through config |
| [Gitea](https://dexidp.io/docs/connectors/gitea/) | yes | no | yes | beta | |
| [OpenStack Keystone](https://dexidp.io/docs/connectors/keystone/) | yes | yes | no | alpha | |

Stable, beta, and alpha are defined as:

* Stable: well tested, in active use, and will not change in backward incompatible ways.
* Beta: tested and unlikely to change in backward incompatible ways.
* Alpha: may be untested by core maintainers and is subject to change in backward incompatible ways.

All changes or deprecations of connector features will be announced in the [release notes][release-notes].

## Documentation

See the [official documentation](https://dexidp.io/docs/) for getting started, configuration, and usage guides.

## Reporting a vulnerability

Please see our [security policy](.github/SECURITY.md) for details about reporting vulnerabilities.

## Getting help

- For feature requests and bugs, file an [issue](https://github.com/dexidp/dex/issues).
- For general discussion about both using and developing Dex:
    - join the [#dexidp](https://cloud-native.slack.com/messages/dexidp) on the CNCF Slack
    - open a new [discussion](https://github.com/dexidp/dex/discussions)

[openid-connect]: https://openid.net/connect/
[standard-claims]: https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
[scopes]: https://dexidp.io/docs/custom-scopes-claims-clients/#scopes
[jwt-io]: https://jwt.io/
[kubernetes]: https://kubernetes.io/docs/reference/access-authn-authz/authentication/#openid-connect-tokens
[aws-sts]: https://docs.aws.amazon.com/STS/latest/APIReference/Welcome.html
[release-notes]: https://github.com/dexidp/dex/releases

## Custom Signup Feature (Fork Addition)

This fork includes a custom user signup feature that allows users to register with email and password.

### Configuration

Enable the signup feature in your `config.yaml`:

```yaml
enablePasswordDB: true  # Required
enableSignup: true      # Enables signup
```

### Captcha (Cloudflare Turnstile)

When a site key is set, `/signup-token` and `/reset-token` (the steps that email a code) require a Turnstile token. The widget stays hidden unless Cloudflare wants the visitor to click a checkbox.

```yaml
captcha:
  siteKey: 0x4AAAAAAA...            # public, rendered into the page
  secretKeyEnv: TURNSTILE_SECRET_KEY # or secretKey: ...; the private key used to verify tokens
  failOpen: false                    # true lets sign-up and reset through when Cloudflare is unreachable
  # hostnames: [auth.example.com]    # hosts a token may be solved on; defaults to the issuer's host
  # verifyURL: ...                   # https only (http allowed for localhost); redirects are not followed
```

Dex checks that siteverify's `hostname` is allowed and that its `action` matches the endpoint (`signup` or `password-reset`). It also refuses a token it has already seen in the last 5 minutes (per replica). Cloudflare's own duplicate check is eventually consistent. Answers for Cloudflare's test keys skip the hostname and action checks.

Without `siteKey` the captcha is off. Cloudflare's test keys (site key `1x00000000000000000000AA` with secret `1x0000000000000000000000000000000AA` always passes, `2x0000000000000000000000000000000AA` always fails) work for local runs.

### Rate limits

Per 15-minute window, sign-up and password reset share each budget; unset values keep the defaults. Counters are in memory per replica. Behind a load balancer, set `web.clientRemoteIP.header` and `trustedProxies`, or every user shares the proxy's IP.

```yaml
authRateLimits:
  codeSendPerIP: 20     # code emails per client IP
  codeSendPerEmail: 5   # code emails per address
  submitPerIP: 30       # sign-up / reset submissions per client IP
  submitPerEmail: 10    # sign-up / reset submissions per address
```

### API Endpoint

**Create a new user:**
```bash
curl -X POST http://127.0.0.1:5556/dex/signup \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "username": "username",
    "password": "password123"
  }'
```

**Response:**
```json
{
  "user_id": "generated-id",
  "email": "user@example.com",
  "username": "username",
  "message": "User created successfully"
}
```

### UI Access

- Signup page: `http://127.0.0.1:5556/dex/signup`
- Signup links automatically appear on login pages when enabled

### Validation Rules

- Email: Required, valid format
- Password: Minimum 8 characters
- Username: Required
- Duplicate emails rejected with 409 Conflict

### Security

- Passwords hashed with bcrypt (cost 10)
- Emails stored in lowercase
- Request body size limit (1MB)
- Input validation and sanitization

### Code Organization

The signup feature is modularized to minimize merge conflicts with upstream:

**New Files:**
- `server/handlers_signup.go` - Complete signup implementation
- `web/templates/signup.html` - Signup form template

**Modified Files (minimal changes):**
- `cmd/dex/config.go` - Config field + validation
- `server/server.go` - Field + route registration
- `server/templates.go` - Template rendering
- `web/templates/login.html` & `password.html` - Conditional signup links

### Testing

```bash
# Run signup tests
go test ./server -run TestHandleSignup -v

# Build and start
go build -o bin/dex ./cmd/dex
./bin/dex serve config.dev.yaml

# Test API
curl -X POST http://127.0.0.1:5556/dex/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"test@test.com","username":"test","password":"password123"}'

# Verify in database
sqlite3 var/sqlite/dex.db "SELECT email, username FROM password;"
```

### Syncing with Upstream

When syncing with upstream dexidp/dex:

1. **No conflict files**: `handlers_signup.go`, `signup.html` (completely custom)
2. **Potential conflicts**: Config, server struct, templates
3. **Resolution**: Re-add the `enableSignup` field and route registration lines

The modular structure isolates ~350 lines of custom code with only ~45 lines of integration changes across 6 existing files.

---

## Contributing

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, guidelines, and how to submit pull requests.

## License

The project is licensed under the [Apache License, Version 2.0](LICENSE).
