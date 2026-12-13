package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/cache"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

const accessUsage = `usage:
  toolkeep access apply -f FILE [-prune]   make the rules match FILE (- for stdin)
  toolkeep access export                   print the current rules as an apply file
  toolkeep access check EMAIL SERVER/TOOL  explain whether a user may call a tool

An apply file looks like:

  {
    "groups":   [{"name": "marketing", "members": ["a@example.com"]}],
    "toolsets": [{"name": "ad-ops", "items": ["ads/*", "wiki/get_*"]}],
    "policies": [{"name": "AdOps", "document": {"statements": [
                   {"effect": "Allow", "actions": ["mcp:CallTool"], "resources": ["mgw:toolset/ad-ops"]},
                   {"effect": "Deny",  "actions": ["mcp:CallTool"], "resources": ["mgw:tool/ads/delete_*"]}]}}],
    "attachments": [{"policy": "AdOps", "group": "marketing"}]
  }

Listed groups and tool sets are replaced in full; listed attachments are added. With
-prune, anything not listed (except built-in policies) is removed.`

func runAccess(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(accessUsage)
	}
	cfg, db, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer db.Close()

	switch args[0] {
	case "apply":
		fs := flag.NewFlagSet("access apply", flag.ContinueOnError)
		file := fs.String("f", "", "apply file (- for stdin)")
		prune := fs.Bool("prune", false, "remove everything not listed")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *file == "" {
			return errors.New(accessUsage)
		}
		var data []byte
		if *file == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(*file)
		}
		if err != nil {
			return err
		}
		ac, err := parseAccessConfig(data)
		if err != nil {
			return err
		}
		if err := db.ApplyAccess(ctx, ac, *prune); err != nil {
			return err
		}
		if err := announce(ctx, cfg.CacheURL); err != nil {
			fmt.Fprintln(os.Stderr, "warning: running gateways will pick up the change within 30 seconds:", err)
		}
		cliAudit(ctx, db, "cli.access.apply", *file, map[string]any{"prune": *prune, "groups": len(ac.Groups), "toolsets": len(ac.Toolsets), "policies": len(ac.Policies), "attachments": len(ac.Attachments)})
		fmt.Printf("applied %d groups, %d tool sets, %d policies, %d attachments\n",
			len(ac.Groups), len(ac.Toolsets), len(ac.Policies), len(ac.Attachments))
	case "export":
		ac, err := db.ExportAccess(ctx)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(ac)
	case "check":
		if len(args) != 3 {
			return errors.New(accessUsage)
		}
		u, err := db.UserByEmail(ctx, args[1])
		if err != nil {
			return fmt.Errorf("%s: %w", args[1], err)
		}
		server, tool, ok := strings.Cut(args[2], "/")
		if !ok {
			return errors.New("name the tool as SERVER/TOOL, e.g. wiki/search")
		}
		engine := access.NewEngine(db, slog.New(slog.DiscardHandler))
		if err := engine.Reload(ctx); err != nil {
			return err
		}
		d := engine.Explain(u.ID, access.ActionCallTool, access.ToolResource(server, tool))
		switch {
		case !u.Active():
			fmt.Printf("DENIED: %s is disabled\n", u.Email)
		case d.Allowed:
			fmt.Printf("ALLOWED by %s\n", strings.Join(d.AllowedBy, ", "))
		case len(d.DeniedBy) > 0:
			fmt.Printf("DENIED explicitly by %s\n", strings.Join(d.DeniedBy, ", "))
		default:
			fmt.Println("DENIED: no policy allows it")
		}
	default:
		return errors.New(accessUsage)
	}
	return nil
}

// parseAccessConfig decodes an apply file strictly and validates every policy.
func parseAccessConfig(data []byte) (store.AccessConfig, error) {
	var ac store.AccessConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ac); err != nil {
		return ac, fmt.Errorf("apply file: %w", err)
	}
	var errs []error
	for _, p := range ac.Policies {
		if err := access.Validate(p.Document); err != nil {
			errs = append(errs, fmt.Errorf("policy %q: %w", p.Name, err))
		}
	}
	for _, t := range ac.Toolsets {
		for _, item := range t.Items {
			if !access.ValidToolsetItem(item) {
				errs = append(errs, fmt.Errorf("toolset %q: item %q must look like SERVER/TOOL (wildcards allowed) or mgw:skill/NAME", t.Name, item))
			}
		}
	}
	return ac, errors.Join(errs...)
}

// announce tells running gateways to reload their rules.
func announce(ctx context.Context, cacheURL string) error {
	kv, err := cache.Open(ctx, cacheURL)
	if err != nil {
		return err
	}
	defer kv.Close()
	return kv.Publish(ctx, access.ChangeChannel)
}
