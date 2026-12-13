package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/mail"
	"os"
	"text/tabwriter"

	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

const usersUsage = `usage:
  toolkeep users add <email> [display name]
  toolkeep users list
  toolkeep users disable <email>
  toolkeep users enable <email>
  toolkeep users unlink <email>   forget the user's single sign-on accounts, e.g. after
                                    their account was recreated at the identity provider`

func runUsers(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usersUsage)
	}
	_, db, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer db.Close()

	switch args[0] {
	case "add":
		if len(args) < 2 || len(args) > 3 {
			return errors.New(usersUsage)
		}
		if _, err := mail.ParseAddress(args[1]); err != nil {
			return fmt.Errorf("invalid e-mail address %q", args[1])
		}
		name := ""
		if len(args) == 3 {
			name = args[2]
		}
		u, err := db.CreateUser(ctx, args[1], name)
		if err != nil {
			return err
		}
		cliAudit(ctx, db, "cli.users.create", u.Email, nil)
		fmt.Printf("added %s (%s)\n", u.Email, u.ID)
	case "list":
		users, err := db.ListUsers(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "EMAIL\tNAME\tROLE\tSTATUS\tID")
		for _, u := range users {
			role, status := "user", "active"
			if u.IsRoot {
				role = "root"
			}
			if !u.Active() {
				status = "disabled"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Email, u.DisplayName, role, status, u.ID)
		}
		return tw.Flush()
	case "unlink":
		if len(args) != 2 {
			return errors.New(usersUsage)
		}
		u, err := db.UserByEmail(ctx, args[1])
		if err != nil {
			return fmt.Errorf("%s: %w", args[1], err)
		}
		if err := db.UnlinkIdentities(ctx, u.ID); err != nil {
			return err
		}
		cliAudit(ctx, db, "cli.users.unlink", u.Email, nil)
		fmt.Printf("unlinked %s; their next sign-in links the account they use\n", u.Email)
	case "disable", "enable":
		if len(args) != 2 {
			return errors.New(usersUsage)
		}
		u, err := db.UserByEmail(ctx, args[1])
		if err != nil {
			return fmt.Errorf("%s: %w", args[1], err)
		}
		if err := db.SetUserDisabled(ctx, u.ID, args[0] == "disable"); err != nil {
			return err
		}
		cliAudit(ctx, db, "cli.users."+args[0], u.Email, nil)
		fmt.Printf("%sd %s\n", args[0], u.Email)
	default:
		return errors.New(usersUsage)
	}
	return nil
}

const providersUsage = `usage:
  toolkeep providers add -kind google|microsoft|oidc -name NAME -client-id ID -client-secret-env VAR
                           [-tenant TENANT_ID]   (microsoft)
                           [-issuer URL]         (oidc)
  toolkeep providers list
  toolkeep providers delete <id>

The client secret is read from the named environment variable so it never appears in
shell history or process listings.`

func runProviders(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(providersUsage)
	}
	cfg, db, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	box, err := secret.NewBox(cfg.EncryptionKey)
	if err != nil {
		return err
	}

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("providers add", flag.ContinueOnError)
		kind := fs.String("kind", "", "google, microsoft or oidc")
		name := fs.String("name", "", "button label on the sign-in page")
		clientID := fs.String("client-id", "", "OAuth client ID")
		secretEnv := fs.String("client-secret-env", "", "environment variable holding the client secret")
		tenant := fs.String("tenant", "", "Microsoft Entra tenant ID")
		issuerFlag := fs.String("issuer", "", "issuer URL for a generic OIDC provider")
		allowHTTP := fs.Bool("allow-http-issuer", false, "accept a plain-http issuer (test identity providers only)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		clientSecret := os.Getenv(*secretEnv)
		if *name == "" || *clientID == "" || *secretEnv == "" || clientSecret == "" {
			return errors.New("-name, -client-id and -client-secret-env (set and non-empty) are required\n" + providersUsage)
		}
		issuer, err := webauth.IssuerFor(*kind, *tenant, *issuerFlag, *allowHTTP)
		if err != nil {
			return err
		}
		p, err := db.CreateProvider(ctx, store.ProviderInput{
			Kind: *kind, Name: *name, Issuer: issuer, ClientID: *clientID, Enabled: true,
			SealSecret: func(id string) []byte { return box.Seal([]byte(clientSecret), []byte("provider:"+id)) },
		})
		if err != nil {
			return err
		}
		cliAudit(ctx, db, "cli.providers.create", p.Name, map[string]any{"issuer": p.Issuer})
		fmt.Printf("added provider %s (%s), issuer %s\n", p.Name, p.ID, p.Issuer)
		fmt.Printf("register this redirect URI with the provider: %s/login/sso/callback\n", cfg.PublicURL)
	case "list":
		providers, err := db.Providers(ctx, false)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tENABLED\tISSUER\tID")
		for _, p := range providers {
			fmt.Fprintf(tw, "%s\t%s\t%t\t%s\t%s\n", p.Name, p.Kind, p.Enabled, p.Issuer, p.ID)
		}
		return tw.Flush()
	case "delete":
		if len(args) != 2 {
			return errors.New(providersUsage)
		}
		if err := db.DeleteProvider(ctx, args[1]); err != nil {
			return err
		}
		cliAudit(ctx, db, "cli.providers.delete", args[1], nil)
		fmt.Println("deleted", args[1])
	default:
		return errors.New(providersUsage)
	}
	return nil
}

const rootUsage = `usage:
  toolkeep root create -email ADDRESS -password-env VAR
  toolkeep root reset -password-env VAR [-remove-factors]

create makes the root account without the setup page, for automated installs. Use a
shared mailbox such as a mailing list.

reset is the last resort when root's password or second factors are lost. It sets a new
password, clears lockouts and signs root out everywhere. With -remove-factors it also
deletes every second factor, so root registers a new one at the next sign-in.

Passwords are read from the named environment variable.`

func runRoot(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "reset" {
		return runRootReset(ctx, args[1:])
	}
	if len(args) == 0 || args[0] != "create" {
		return errors.New(rootUsage)
	}
	fs := flag.NewFlagSet("root create", flag.ContinueOnError)
	email := fs.String("email", "", "root e-mail address")
	passwordEnv := fs.String("password-env", "", "environment variable holding the password")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if _, err := mail.ParseAddress(*email); err != nil {
		return fmt.Errorf("invalid e-mail address %q", *email)
	}
	hash, err := secret.HashPassword(os.Getenv(*passwordEnv))
	if err != nil {
		return err
	}
	_, db, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	token := secret.NewToken()
	if err := db.SetSetupToken(ctx, secret.Hash(token)); err != nil {
		return err
	}
	u, err := db.CreateRoot(ctx, secret.Hash(token), *email, hash)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, "cli.root.create", u.Email, nil)
	fmt.Printf("created root %s; sign in and register a second factor\n", u.Email)
	return nil
}

func runRootReset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("root reset", flag.ContinueOnError)
	passwordEnv := fs.String("password-env", "", "environment variable holding the new password")
	removeFactors := fs.Bool("remove-factors", false, "delete every second factor of root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	hash, err := secret.HashPassword(os.Getenv(*passwordEnv))
	if err != nil {
		return err
	}
	_, db, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	u, err := db.ResetRoot(ctx, hash, *removeFactors)
	if err != nil {
		return err
	}
	cliAudit(ctx, db, "cli.root.reset", u.Email, map[string]any{"removeFactors": *removeFactors})
	fmt.Printf("reset root %s: new password set, signed out everywhere", u.Email)
	if *removeFactors {
		fmt.Print(", second factors removed")
	}
	fmt.Println()
	return nil
}
