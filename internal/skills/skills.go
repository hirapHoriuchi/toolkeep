// Package skills serves Agent Skills over MCP with the Skills extension
// (io.modelcontextprotocol/skills): skills/list and skills/get describe the skills a
// user may use, and their files are read as skill:// resources.
//
// Skills are directories under a skills directory, each holding a SKILL.md whose YAML
// frontmatter names it. Who may use a skill is decided by policies (skill:Use on
// mgw:skill/NAME), like tools.
package skills

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// Extension is the Skills extension's identifier.
const Extension = "io.modelcontextprotocol/skills"

// Limits the extension asks servers to stay within.
const (
	maxFiles = 512
	maxBytes = 16 << 20
)

const pollInterval = 30 * time.Second

// namePattern is the Agent Skills naming rule: lowercase letters, digits and hyphens.
var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)

// filePattern limits file paths to characters that need no escaping in a skill:// URI,
// so URIs are built and parsed the same way everywhere.
var filePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// File is one file of a skill.
type File struct {
	Path   string // relative to the skill's directory, with forward slashes
	Data   []byte
	Digest string // "sha256:<hex>"
}

// Skill is one loaded skill.
type Skill struct {
	Name        string
	Frontmatter map[string]any
	Files       []File // SKILL.md first
}

// Description returns the frontmatter description.
func (s *Skill) Description() string {
	d, _ := s.Frontmatter["description"].(string)
	return d
}

// URI returns the resource URI of one of the skill's files.
func (s *Skill) URI(file string) string { return "skill://" + s.Name + "/" + file }

// File returns a file by its relative path.
func (s *Skill) File(p string) (File, bool) {
	for _, f := range s.Files {
		if f.Path == p {
			return f, true
		}
	}
	return File{}, false
}

// Catalog holds the skills of a directory and reloads them when files change.
type Catalog struct {
	dir    string
	logger *slog.Logger

	mu       sync.RWMutex
	skills   map[string]*Skill
	stamp    string
	onChange func()
}

// New creates a catalog for dir; an empty dir serves no skills. Call Reload to load.
func New(dir string, logger *slog.Logger) *Catalog {
	return &Catalog{dir: dir, logger: logger, skills: map[string]*Skill{}}
}

// OnChange registers f to run after the set of skills changes.
func (c *Catalog) OnChange(f func()) { c.onChange = f }

// Get returns a skill by name.
func (c *Catalog) Get(name string) (*Skill, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s, ok := c.skills[name]
	return s, ok
}

// All returns every skill, by name.
func (c *Catalog) All() []*Skill {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*Skill, 0, len(c.skills))
	for _, s := range c.skills {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *Skill) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Reload reads the directory again if any file changed. Skills that fail validation are
// skipped with a log message; the others are served.
func (c *Catalog) Reload() error {
	if c.dir == "" {
		return nil
	}
	stamp, err := fingerprint(c.dir)
	if err != nil {
		return err
	}
	c.mu.RLock()
	same := stamp == c.stamp
	c.mu.RUnlock()
	if same {
		return nil
	}
	dir, err := os.OpenRoot(c.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	loaded := map[string]*Skill{}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		s, err := loadDir(dir, e.Name())
		if err != nil {
			c.logger.Error("ignoring invalid skill", "skill", e.Name(), "err", err)
			continue
		}
		loaded[s.Name] = s
	}
	c.mu.Lock()
	c.skills, c.stamp = loaded, stamp
	onChange := c.onChange
	c.mu.Unlock()
	c.logger.Info("skills loaded", "skills", len(loaded))
	if onChange != nil {
		onChange()
	}
	return nil
}

// Watch reloads every pollInterval until ctx ends.
func (c *Catalog) Watch(ctx context.Context) {
	if c.dir == "" {
		return
	}
	t := time.NewTicker(pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.Reload(); err != nil {
				c.logger.Warn("reloading skills failed", "err", err)
			}
		}
	}
}

// fingerprint summarizes names, sizes and modification times under dir, so unchanged
// directories are not re-read.
func fingerprint(dir string) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(os.DirFS(dir), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%d\x00%d\x00", p, info.Size(), info.ModTime().UnixNano())
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// loadDir reads one skill through an os.Root confined to the skill's own directory, so
// no path, even a link swapped in while loading, can reach a file outside it.
func loadDir(dir *os.Root, name string) (*Skill, error) {
	if !namePattern.MatchString(name) {
		return nil, fmt.Errorf("directory name %q: use lowercase letters, digits and hyphens", name)
	}
	root, err := dir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return load(root, name)
}

// load reads and validates the skill in root. Symbolic links and hidden files are
// skipped; limits are checked before anything is read.
func load(root *os.Root, name string) (*Skill, error) {
	s := &Skill{Name: name}
	total := 0
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") && p != "." {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // directories are walked; links and devices are skipped
		}
		if !filePattern.MatchString(p) {
			return fmt.Errorf("file name %q: use letters, digits, '.', '_' and '-'", p)
		}
		if len(s.Files) >= maxFiles {
			return fmt.Errorf("more than %d files", maxFiles)
		}
		data, err := readLimited(root, p, maxBytes-total)
		if err != nil {
			return err
		}
		total += len(data)
		sum := sha256.Sum256(data)
		s.Files = append(s.Files, File{Path: p, Data: data, Digest: "sha256:" + hex.EncodeToString(sum[:])})
		return nil
	})
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(s.Files, func(f File) bool { return f.Path == "SKILL.md" })
	if i < 0 {
		return nil, errors.New("no SKILL.md")
	}
	s.Files[0], s.Files[i] = s.Files[i], s.Files[0]
	fm, err := frontmatter(s.Files[0].Data)
	if err != nil {
		return nil, fmt.Errorf("SKILL.md: %w", err)
	}
	if fm["name"] != name {
		return nil, fmt.Errorf("SKILL.md: name %v must match the directory name %q", fm["name"], name)
	}
	if d, _ := fm["description"].(string); strings.TrimSpace(d) == "" {
		return nil, errors.New("SKILL.md: description is required")
	}
	// The frontmatter is sent as JSON; values YAML allows but JSON does not (NaN,
	// non-string keys) would break every listing that includes this skill.
	if _, err := json.Marshal(fm); err != nil {
		return nil, fmt.Errorf("SKILL.md: frontmatter cannot be sent as JSON: %w", err)
	}
	s.Frontmatter = fm
	return s, nil
}

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// readLimited reads a regular file, failing once it is longer than limit bytes, so an
// oversized file is never read whole.
func readLimited(root *os.Root, p string, limit int) ([]byte, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("larger than %d MiB in total", maxBytes>>20)
	}
	return data, nil
}

// frontmatter parses the YAML block that a SKILL.md starts with.
func frontmatter(data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	rest, ok := bytes.CutPrefix(data, []byte("---\n"))
	if !ok {
		if rest, ok = bytes.CutPrefix(data, []byte("---\r\n")); !ok {
			return nil, errors.New("must start with YAML frontmatter between --- lines")
		}
	}
	block, _, ok := cutLine(rest, "---")
	if !ok {
		return nil, errors.New("frontmatter is not closed with ---")
	}
	fm := map[string]any{}
	if err := yaml.Unmarshal(block, &fm); err != nil {
		return nil, fmt.Errorf("frontmatter: %w", err)
	}
	return fm, nil
}

// cutLine splits data at the first line equal to sep.
func cutLine(data []byte, sep string) (before, after []byte, ok bool) {
	for off := 0; off <= len(data); {
		end := bytes.IndexByte(data[off:], '\n')
		line := data[off:]
		if end >= 0 {
			line = data[off : off+end]
		}
		if strings.TrimRight(string(line), "\r") == sep {
			if end < 0 {
				return data[:off], nil, true
			}
			return data[:off], data[off+end+1:], true
		}
		if end < 0 {
			break
		}
		off += end + 1
	}
	return nil, nil, false
}

// SplitURI parses skill://NAME/PATH. The path must be clean and relative.
func SplitURI(uri string) (name, file string, ok bool) {
	rest, ok := strings.CutPrefix(uri, "skill://")
	if !ok {
		return "", "", false
	}
	name, file, ok = strings.Cut(rest, "/")
	if !ok || !filePattern.MatchString(file) || path.Clean(file) != file || strings.HasPrefix(file, "..") {
		return "", "", false
	}
	return name, file, true
}
