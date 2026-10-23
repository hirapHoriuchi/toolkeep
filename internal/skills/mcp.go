package skills

import (
	"context"
	"mime"
	"path"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// cacheTTL tells clients how long a listing stays fresh. Listings depend on the user's
// permissions, so they are private to the user.
const (
	cacheTTL   = 60_000 // milliseconds
	cacheScope = "private"
)

// Access decides, for one user, whether they may use a skill.
type Access func(name string) bool

// Capabilities declares the extension and the resources it serves through.
func Capabilities(caps *mcp.ServerCapabilities) {
	if caps.Resources == nil {
		caps.Resources = &mcp.ResourceCapabilities{}
	}
	caps.AddExtension(Extension, nil)
}

type manifestFile struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

type entry struct {
	URI         string         `json:"uri"`
	Frontmatter map[string]any `json:"frontmatter"`
	Resources   []manifestFile `json:"resources"`
}

func entryOf(s *Skill) entry {
	e := entry{URI: s.URI("SKILL.md"), Frontmatter: s.Frontmatter}
	for _, f := range s.Files {
		e.Resources = append(e.Resources, manifestFile{URI: s.URI(f.Path), Digest: f.Digest, Size: len(f.Data)})
	}
	return e
}

type cached struct {
	ResultType string `json:"resultType"`
	TTLMs      int    `json:"ttlMs"`
	CacheScope string `json:"cacheScope"`
}

var complete = cached{ResultType: "complete", TTLMs: cacheTTL, CacheScope: cacheScope}

type listParams struct {
	mcp.ParamsBase
	Cursor string `json:"cursor,omitempty"`
}

type listResult struct {
	mcp.ResultBase
	cached
	Skills []entry `json:"skills"`
}

type getParams struct {
	mcp.ParamsBase
	URI string `json:"uri"`
}

type getResult struct {
	mcp.ResultBase
	cached
	Skill entry `json:"skill"`
}

func unknown(uri string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "unknown skill: " + uri}
}

// Install serves the catalog on one user's MCP server. allowed is that user's access;
// onRead runs for every file read, e.g. to audit skill use.
func Install(srv *mcp.Server, c *Catalog, allowed Access, onRead func(uri string)) error {
	if err := mcp.AddReceivingCustomMethod(srv, "skills/list",
		func(_ context.Context, _ *mcp.ServerSession, _ *listParams) (*listResult, error) {
			res := &listResult{cached: complete, Skills: []entry{}}
			for _, s := range c.All() {
				if allowed(s.Name) {
					res.Skills = append(res.Skills, entryOf(s))
				}
			}
			return res, nil
		}); err != nil {
		return err
	}
	if err := mcp.AddReceivingCustomMethod(srv, "skills/get",
		func(_ context.Context, _ *mcp.ServerSession, p *getParams) (*getResult, error) {
			name, file, ok := SplitURI(p.URI)
			s, found := c.Get(name)
			if !ok || file != "SKILL.md" || !found || !allowed(name) {
				return nil, unknown(p.URI)
			}
			return &getResult{cached: complete, Skill: entryOf(s)}, nil
		}); err != nil {
		return err
	}
	srv.AddResourceTemplate(&mcp.ResourceTemplate{
		Name: "skill-files", URITemplate: "skill://{name}/{+path}",
		Description: "Files of the Agent Skills you may use; list them with skills/list.",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		uri := req.Params.URI
		name, file, ok := SplitURI(uri)
		s, found := c.Get(name)
		// Skills the user may not use look exactly like skills that do not exist.
		if !ok || !found || !allowed(name) {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		f, ok := s.File(file)
		if !ok {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		if onRead != nil {
			onRead(uri)
		}
		return &mcp.ReadResourceResult{
			Cacheable: mcp.Cacheable{TTLMs: cacheTTL, CacheScope: cacheScope},
			Contents:  []*mcp.ResourceContents{contents(uri, f)},
		}, nil
	})
	return nil
}

// contents returns a file as text when it is UTF-8, so the bytes and the digest agree,
// and as a blob otherwise.
func contents(uri string, f File) *mcp.ResourceContents {
	mt := mime.TypeByExtension(path.Ext(f.Path))
	if path.Ext(f.Path) == ".md" {
		mt = "text/markdown"
	}
	if len(f.Data) == 0 {
		// An empty text would be omitted from the JSON; an empty blob is not.
		if mt == "" {
			mt = "text/plain"
		}
		return &mcp.ResourceContents{URI: uri, MIMEType: mt, Blob: []byte{}}
	}
	if utf8.Valid(f.Data) {
		if mt == "" {
			mt = "text/plain"
		}
		return &mcp.ResourceContents{URI: uri, MIMEType: mt, Text: string(f.Data)}
	}
	if mt == "" {
		mt = "application/octet-stream"
	}
	return &mcp.ResourceContents{URI: uri, MIMEType: mt, Blob: f.Data}
}
