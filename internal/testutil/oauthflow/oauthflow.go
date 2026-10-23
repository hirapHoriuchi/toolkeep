// Package oauthflow signs a test user in to a running gateway the way a person would in
// a browser: SSO through the fake identity provider, then the consent page. It returns
// an MCP client transport that performs the OAuth flow on demand.
package oauthflow

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// RedirectURL is where the gateway sends the authorization code. Nothing listens there;
// the browser simulation stops at the redirect and reads the code from it.
const RedirectURL = "http://127.0.0.1:53682/callback"

const maxSteps = 20

var (
	ssoForm     = regexp.MustCompile(`action="/login/sso/([^"]+)"`)
	hiddenInput = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)"`)
)

// ErrDenied is returned when the gateway shows an error page instead of continuing.
var ErrDenied = errors.New("sign-in did not complete")

// Transport returns an MCP transport for endpoint that signs in as email when the gateway
// asks for authorization.
func Transport(endpoint, email string) (*mcp.StreamableClientTransport, error) {
	h, err := Handler(email)
	if err != nil {
		return nil, err
	}
	return &mcp.StreamableClientTransport{Endpoint: endpoint, OAuthHandler: h}, nil
}

// Handler returns an OAuth handler that registers dynamically and signs in as email.
func Handler(email string) (*auth.AuthorizationCodeHandler, error) {
	return auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:              "Drawbridge E2E",
				RedirectURIs:            []string{RedirectURL},
				TokenEndpointAuthMethod: "none",
			},
		},
		RedirectURL:              RedirectURL,
		RequestRefreshToken:      true,
		AuthorizationCodeFetcher: Fetcher(email),
	})
}

// Fetcher drives the browser part of the flow and returns the authorization code.
func Fetcher(email string) auth.AuthorizationCodeFetcher {
	return func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		jar, _ := cookiejar.New(nil)
		b := &browser{
			client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
			email:  email,
		}
		return b.run(ctx, args.URL)
	}
}

type browser struct {
	client *http.Client
	email  string
}

func (b *browser) run(ctx context.Context, start string) (*auth.AuthorizationResult, error) {
	method, target, form := http.MethodGet, start, url.Values(nil)
	for range maxSteps {
		resp, body, err := b.do(ctx, method, target, form)
		if err != nil {
			return nil, err
		}
		here := resp.Request.URL

		if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			next, err := here.Parse(loc)
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(next.String(), RedirectURL) {
				q := next.Query()
				if e := q.Get("error"); e != "" {
					return nil, fmt.Errorf("%w: %s: %s", ErrDenied, e, q.Get("error_description"))
				}
				return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
			}
			method, target, form = http.MethodGet, next.String(), nil
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%w: %s returned %d: %s", ErrDenied, here.Path, resp.StatusCode, snippet(body))
		}

		switch {
		case here.Path == "/login":
			m := ssoForm.FindStringSubmatch(body)
			if m == nil {
				return nil, fmt.Errorf("%w: no identity provider on the sign-in page", ErrDenied)
			}
			method, target, form = http.MethodPost, here.ResolveReference(&url.URL{Path: "/login/sso/" + m[1]}).String(), hidden(body)
		case here.Path == "/authorize": // the fake identity provider's sign-in form
			form = hidden(body)
			form.Set("email", b.email)
			method, target = http.MethodPost, here.String()
		case here.Path == "/oauth/authorize": // the gateway's consent page
			form = hidden(body)
			form.Set("decision", "allow")
			method, target = http.MethodPost, here.ResolveReference(&url.URL{Path: "/oauth/authorize"}).String()
		default:
			return nil, fmt.Errorf("%w: unexpected page %s: %s", ErrDenied, here, snippet(body))
		}
	}
	return nil, fmt.Errorf("%w: too many steps", ErrDenied)
}

func (b *browser) do(ctx context.Context, method, target string, form url.Values) (*http.Response, string, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, "", err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp, string(data), err
}

func hidden(page string) url.Values {
	v := url.Values{}
	for _, m := range hiddenInput.FindAllStringSubmatch(page, -1) {
		v.Set(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return v
}

func snippet(s string) string {
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
