// Package oauthflow signs a test user in to a running gateway the way a person would in
// a browser: SSO through the fake identity provider, then the consent page. It returns
// an MCP client transport that performs the OAuth flow on demand, and a Browser that can
// visit the gateway's pages as the signed-in user.
package oauthflow

import (
	"bytes"
	"context"
	"encoding/json"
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

const maxSteps = 25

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
		page, err := NewBrowser(email).Visit(ctx, args.URL)
		if err != nil {
			return nil, err
		}
		if page.Redirect == nil {
			return nil, fmt.Errorf("%w: ended on %s", ErrDenied, page.URL)
		}
		q := page.Redirect.Query()
		if e := q.Get("error"); e != "" {
			return nil, fmt.Errorf("%w: %s: %s", ErrDenied, e, q.Get("error_description"))
		}
		return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
	}
}

// Browser keeps cookies, so after signing in once it acts as that user.
type Browser struct {
	client *http.Client
	email  string
}

// NewBrowser returns a browser that signs in as email whenever a page asks.
func NewBrowser(email string) *Browser {
	jar, _ := cookiejar.New(nil)
	return &Browser{
		client: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		email:  email,
	}
}

// Page is where a visit ended: an ordinary page, or a redirect to RedirectURL.
type Page struct {
	URL      *url.URL
	Status   int
	Body     string
	Redirect *url.URL // set when the flow ended at RedirectURL
}

// Visit opens target and follows redirects, signing in through SSO and approving
// consent on the way, until it reaches a page it has nothing to do on.
func (b *Browser) Visit(ctx context.Context, target string) (Page, error) {
	return b.run(ctx, http.MethodGet, target, nil)
}

// Post submits a form and follows the result like Visit.
func (b *Browser) Post(ctx context.Context, target string, form url.Values) (Page, error) {
	return b.run(ctx, http.MethodPost, target, form)
}

// JSON sends a JSON request with the browser's cookies, signing in first if needed by
// visiting signIn, and decodes the answer into out. It returns the status code.
func (b *Browser) JSON(ctx context.Context, method, target string, body, out any) (int, error) {
	var r io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, r)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode, nil
}

func (b *Browser) run(ctx context.Context, method, target string, form url.Values) (Page, error) {
	for range maxSteps {
		resp, body, err := b.do(ctx, method, target, form)
		if err != nil {
			return Page{}, err
		}
		here := resp.Request.URL

		if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			next, err := here.Parse(loc)
			if err != nil {
				return Page{}, err
			}
			if strings.HasPrefix(next.String(), RedirectURL) {
				return Page{URL: here, Status: resp.StatusCode, Redirect: next}, nil
			}
			method, target, form = http.MethodGet, next.String(), nil
			continue
		}
		page := Page{URL: here, Status: resp.StatusCode, Body: body}
		if resp.StatusCode != http.StatusOK {
			return page, fmt.Errorf("%w: %s returned %d: %s", ErrDenied, here.Path, resp.StatusCode, snippet(body))
		}

		switch {
		case here.Path == "/login":
			m := ssoForm.FindStringSubmatch(body)
			if m == nil {
				return page, fmt.Errorf("%w: no identity provider on the sign-in page", ErrDenied)
			}
			method, target, form = http.MethodPost, here.ResolveReference(&url.URL{Path: "/login/sso/" + m[1]}).String(), hidden(body)
		case here.Path == "/authorize" && strings.Contains(body, "Fake identity provider"):
			form = hidden(body)
			form.Set("email", b.email)
			method, target = http.MethodPost, here.String()
		case here.Path == "/oauth/authorize": // the gateway's consent page
			form = hidden(body)
			form.Set("decision", "allow")
			method, target = http.MethodPost, here.ResolveReference(&url.URL{Path: "/oauth/authorize"}).String()
		default:
			return page, nil
		}
	}
	return Page{}, fmt.Errorf("%w: too many steps", ErrDenied)
}

func (b *Browser) do(ctx context.Context, method, target string, form url.Values) (*http.Response, string, error) {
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
