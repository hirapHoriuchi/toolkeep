package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/access"
	"github.com/hirapHoriuchi/toolkeep/internal/mcpproxy"
	"github.com/hirapHoriuchi/toolkeep/internal/servers"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/tokens"
	"github.com/hirapHoriuchi/toolkeep/internal/upstream"
	"github.com/hirapHoriuchi/toolkeep/internal/webauth"
)

// --- directory ---

// directory lists the names of users, groups and tool sets for pickers and labels, so
// that each page needs only its own permission: someone managing policies can pick a
// group to attach to without being allowed to manage groups.
func (a *API) directory(w http.ResponseWriter, r *http.Request, _ caller) {
	users, err := a.opts.Store.ListUsers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	type user struct {
		ID       string `json:"id"`
		Email    string `json:"email"`
		Root     bool   `json:"root"`
		Disabled bool   `json:"disabled"`
	}
	type named struct {
		ID          string
		Name        string
		Description string
		PolicyID    string `json:"policyId,omitempty"`
	}
	policyIDs := map[string]string{}
	for _, p := range d.Policies {
		policyIDs[p.Name] = p.ID
	}
	out := struct {
		Users    []user  `json:"users"`
		Groups   []named `json:"groups"`
		Toolsets []named `json:"toolsets"`
	}{Users: []user{}, Groups: []named{}, Toolsets: []named{}}
	for _, u := range users {
		out.Users = append(out.Users, user{ID: u.ID, Email: u.Email, Root: u.IsRoot, Disabled: !u.Active()})
	}
	for _, g := range d.Groups {
		out.Groups = append(out.Groups, named{ID: g.ID, Name: g.Name, Description: g.Description})
	}
	for _, t := range d.Toolsets {
		out.Toolsets = append(out.Toolsets, named{ID: t.ID, Name: t.Name, Description: t.Description, PolicyID: policyIDs[store.ToolsetPolicyName(t.Name)]})
	}
	writeJSON(w, http.StatusOK, out)
}

// --- servers ---

func (a *API) listServers(w http.ResponseWriter, r *http.Request, _ caller) {
	list, err := a.opts.Registry.List(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	tools := a.opts.Pool.Tools()
	type row struct {
		servers.View
		Tools int `json:"tools"`
	}
	out := make([]row, 0, len(list))
	for _, v := range list {
		out = append(out, row{View: v, Tools: len(tools[v.Name])})
	}
	writeJSON(w, http.StatusOK, out)
}

type serverInput struct {
	upstream.ServerConfig
	Enabled *bool `json:"enabled"`
	// Secrets replaces stored secrets per kind; omitted kinds are kept.
	Secrets servers.SecretsUpdate `json:"secrets"`
}

func (a *API) saveServer(w http.ResponseWriter, r *http.Request, c caller) {
	var in serverInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	if name := r.PathValue("name"); name != "" {
		in.Name = name
	}
	c.event.Target = in.Name
	enabled := in.Enabled == nil || *in.Enabled
	if err := a.opts.Registry.Save(r.Context(), in.ServerConfig, in.Secrets, enabled); err != nil {
		a.fail(w, err)
		return
	}
	a.opts.Logger.Info("upstream server saved", "server", in.Name)
	a.announce(r.Context(), servers.ChangeChannel)
	writeJSON(w, http.StatusOK, map[string]string{"name": in.Name})
}

func (a *API) deleteServer(w http.ResponseWriter, r *http.Request, _ caller) {
	if err := a.opts.Registry.Delete(r.Context(), r.PathValue("name")); err != nil {
		a.fail(w, err)
		return
	}
	a.opts.Logger.Info("upstream server deleted", "server", r.PathValue("name"))
	a.announce(r.Context(), servers.ChangeChannel)
	w.WriteHeader(http.StatusNoContent)
}

// toolView is one tool in the catalog.
type toolView struct {
	Server      string `json:"server"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
}

// maxPage bounds a page of tools.
const maxPage = 500

// searchTools pages through the shared catalog. q matches server, name, title or
// description, ignoring case.
func (a *API) searchTools(w http.ResponseWriter, r *http.Request, _ caller) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	server := r.URL.Query().Get("server")
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > maxPage {
		limit = maxPage
	}
	var all []toolView
	for srv, tools := range a.opts.Pool.Tools() {
		if server != "" && srv != server {
			continue
		}
		for _, t := range tools {
			v := toolView{Server: srv, Name: t.Name, Title: t.Title, Description: t.Description}
			if q == "" || strings.Contains(strings.ToLower(srv+"/"+v.Name+" "+v.Title+" "+v.Description), q) {
				all = append(all, v)
			}
		}
	}
	slices.SortFunc(all, func(x, y toolView) int { return strings.Compare(x.Server+"/"+x.Name, y.Server+"/"+y.Name) })
	total := len(all)
	if offset < 0 || offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": all[offset:end]})
}

// --- skills ---

type skillView struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Item        string   `json:"item"` // what to put in a tool set or policy
	Files       []string `json:"files"`
}

func (a *API) listSkills(w http.ResponseWriter, _ *http.Request, _ caller) {
	out := []skillView{}
	if a.opts.Skills != nil {
		for _, s := range a.opts.Skills.All() {
			v := skillView{Name: s.Name, Description: s.Description(), Item: access.SkillResource(s.Name)}
			for _, f := range s.Files {
				v.Files = append(v.Files, f.Path)
			}
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// --- tool sets ---

func (a *API) listToolsets(w http.ResponseWriter, r *http.Request, _ caller) {
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	policyIDs := map[string]string{}
	for _, p := range d.Policies {
		policyIDs[p.Name] = p.ID
	}
	type row struct {
		store.Toolset
		PolicyID string `json:"policyId"`
	}
	out := []row{}
	for _, t := range d.Toolsets {
		out = append(out, row{Toolset: t, PolicyID: policyIDs[store.ToolsetPolicyName(t.Name)]})
	}
	writeJSON(w, http.StatusOK, out)
}

type toolsetInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Items       []string `json:"items"`
}

func (a *API) saveToolset(w http.ResponseWriter, r *http.Request, c caller) {
	var in toolsetInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target = in.Name
	for _, item := range in.Items {
		if !access.ValidToolsetItem(item) {
			badRequest(w, fmt.Errorf("item %q must look like SERVER/TOOL (wildcards allowed) or mgw:skill/NAME", item))
			return
		}
	}
	if !validName(in.Name) {
		badRequest(w, errors.New("name: use letters, digits, '.', '_' or '-' (up to 64)"))
		return
	}
	id, err := a.opts.Store.SaveToolset(r.Context(), r.PathValue("id"), in.Name, in.Description, in.Items)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (a *API) deleteToolset(w http.ResponseWriter, r *http.Request, _ caller) {
	if err := a.opts.Store.DeleteToolset(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func validName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || (i > 0 && (c == '.' || c == '_' || c == '-'))
		if !ok {
			return false
		}
	}
	return true
}

// --- groups ---

func (a *API) listGroups(w http.ResponseWriter, r *http.Request, _ caller) {
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	if d.Groups == nil {
		d.Groups = []store.Group{}
	}
	writeJSON(w, http.StatusOK, d.Groups)
}

type groupInput struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Members     []string `json:"members"` // user IDs
}

// rootOnlyMessage explains refusals of changes that would affect administrative rights.
const rootOnlyMessage = "only root can change who holds administrative rights"

// errRootOnly refuses a change to administrative rights by someone other than root.
type errRootOnly string

func (e errRootOnly) Error() string { return string(e) }

// rootOnly returns the checks for c: none for root, otherwise checks.
func rootOnly(c caller, checks ...store.Check) []store.Check {
	if c.user.IsRoot {
		return nil
	}
	return checks
}

// groupNotAdmin refuses changes to a group that carries a policy allowing or denying
// admin actions: changing its members or deleting it changes administrative rights.
func groupNotAdmin(id string) store.Check {
	return func(ctx context.Context, q store.Querier) error {
		if id == "" {
			return nil
		}
		docs, err := store.GroupPolicies(ctx, q, id)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(docs, func(d json.RawMessage) bool { return access.MentionsAdmin(d) }) {
			return errRootOnly(rootOnlyMessage)
		}
		return nil
	}
}

// policyNotAdmin refuses changes involving a stored policy about administration.
func policyNotAdmin(id, message string) store.Check {
	return func(ctx context.Context, q store.Querier) error {
		if id == "" {
			return nil
		}
		doc, err := store.PolicyDocument(ctx, q, id)
		if err != nil {
			return err
		}
		if access.MentionsAdmin(doc) {
			return errRootOnly(message)
		}
		return nil
	}
}

func (a *API) saveGroup(w http.ResponseWriter, r *http.Request, c caller) {
	var in groupInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target, c.event.Details = in.Name, map[string]any{"members": len(in.Members)}
	if !validName(strings.ReplaceAll(in.Name, " ", "_")) {
		badRequest(w, errors.New("name: use letters, digits, spaces, '.', '_' or '-' (up to 64)"))
		return
	}
	if in.Members == nil {
		in.Members = []string{}
	}
	id, err := a.opts.Store.SaveGroup(r.Context(), r.PathValue("id"), in.Name, in.Description, in.Members,
		rootOnly(c, groupNotAdmin(r.PathValue("id")))...)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request, c caller) {
	if err := a.opts.Store.DeleteGroup(r.Context(), r.PathValue("id"), rootOnly(c, groupNotAdmin(r.PathValue("id")))...); err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- policies and attachments ---

func (a *API) listPolicies(w http.ResponseWriter, r *http.Request, _ caller) {
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d.Policies)
}

type policyInput struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Document    json.RawMessage `json:"document"`
}

func (a *API) savePolicy(w http.ResponseWriter, r *http.Request, c caller) {
	var in policyInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target, c.event.Details = in.Name, map[string]any{"document": in.Document}
	if !validName(in.Name) {
		badRequest(w, errors.New("name: use letters, digits, '.', '_' or '-' (up to 64)"))
		return
	}
	if err := access.Validate(in.Document); err != nil {
		badRequest(w, err)
		return
	}
	// Policies about administration, before or after the change, are root's alone:
	// otherwise a partial administrator could write themselves a wider one.
	const message = "only root can write policies about administration"
	if !c.user.IsRoot && access.MentionsAdmin(in.Document) {
		writeError(w, http.StatusForbidden, message)
		return
	}
	id, err := a.opts.Store.SavePolicy(r.Context(), r.PathValue("id"), in.Name, in.Description, in.Document,
		rootOnly(c, policyNotAdmin(r.PathValue("id"), message))...)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	writeJSON(w, http.StatusOK, map[string]string{"id": id})
}

func (a *API) deletePolicy(w http.ResponseWriter, r *http.Request, c caller) {
	if err := a.opts.Store.DeletePolicy(r.Context(), r.PathValue("id"),
		rootOnly(c, policyNotAdmin(r.PathValue("id"), "only root can delete policies about administration"))...); err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) listAttachments(w http.ResponseWriter, r *http.Request, _ caller) {
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	type row struct {
		PolicyID      string `json:"policyId"`
		PrincipalType string `json:"principalType"`
		PrincipalID   string `json:"principalId"`
	}
	out := []row{}
	for _, at := range d.Attachments {
		out = append(out, row(at))
	}
	writeJSON(w, http.StatusOK, out)
}

// matrix answers the access matrix: each group × tool set cell says whether the tool
// set's managed policy is attached, and what the group's other policies already allow or
// deny of it, so that an unticked box is not read as "no access".
func (a *API) matrix(w http.ResponseWriter, r *http.Request, _ caller) {
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	type named struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		PolicyID    string `json:"policyId,omitempty"`
		Items       int    `json:"items"`
	}
	type cell struct {
		GroupID   string   `json:"groupId"`
		ToolsetID string   `json:"toolsetId"`
		Attached  bool     `json:"attached"`
		Via       []string `json:"via"`
		DeniedBy  []string `json:"deniedBy"`
		Full      bool     `json:"full"`
	}
	out := struct {
		Groups   []named `json:"groups"`
		Toolsets []named `json:"toolsets"`
		Cells    []cell  `json:"cells"`
	}{Groups: []named{}, Toolsets: []named{}, Cells: []cell{}}
	policyIDs := map[string]string{}
	for _, p := range d.Policies {
		policyIDs[p.Name] = p.ID
	}
	attached := map[[2]string]bool{}
	for _, at := range d.Attachments {
		if at.PrincipalType == store.PrincipalGroup {
			attached[[2]string{at.PolicyID, at.PrincipalID}] = true
		}
	}
	for _, g := range d.Groups {
		out.Groups = append(out.Groups, named{ID: g.ID, Name: g.Name, Description: g.Description})
	}
	for _, t := range d.Toolsets {
		pid := policyIDs[store.ToolsetPolicyName(t.Name)]
		out.Toolsets = append(out.Toolsets, named{ID: t.ID, Name: t.Name, Description: t.Description, PolicyID: pid, Items: len(t.Items)})
		for _, g := range d.Groups {
			cov := a.opts.Rules.GroupCoverage(g.ID, t.Items, pid)
			c := cell{GroupID: g.ID, ToolsetID: t.ID, Attached: pid != "" && attached[[2]string{pid, g.ID}],
				Via: cov.Via, DeniedBy: cov.DeniedBy, Full: cov.Full}
			if c.Via == nil {
				c.Via = []string{}
			}
			if c.DeniedBy == nil {
				c.DeniedBy = []string{}
			}
			out.Cells = append(out.Cells, c)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

type attachmentInput struct {
	PolicyID      string `json:"policyId"`
	PrincipalType string `json:"principalType"`
	PrincipalID   string `json:"principalId"`
	Attached      bool   `json:"attached"`
}

func (a *API) setAttachment(w http.ResponseWriter, r *http.Request, c caller) {
	var in attachmentInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target = in.PolicyID
	c.event.Details = map[string]any{"principalType": in.PrincipalType, "principalId": in.PrincipalID, "attached": in.Attached}
	// Attaching or detaching a policy about administration changes who administers
	// Toolkeep (a detached Deny widens rights too); only root may do that.
	err := a.opts.Store.SetAttachment(r.Context(), store.Attachment{PolicyID: in.PolicyID, PrincipalType: in.PrincipalType, PrincipalID: in.PrincipalID}, in.Attached,
		rootOnly(c, policyNotAdmin(in.PolicyID, rootOnlyMessage))...)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.accessChanged(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- users ---

type userView struct {
	ID          string   `json:"id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"displayName"`
	Root        bool     `json:"root"`
	Disabled    bool     `json:"disabled"`
	Groups      []string `json:"groups"` // group IDs
	// Password is "set" when the user can sign in with a password, "invited" while an
	// invitation is pending, and empty otherwise.
	Password string `json:"password"`
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request, _ caller) {
	users, err := a.opts.Store.ListUsers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	d, err := a.opts.Store.LoadAccess(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	groups := map[string][]string{}
	for _, g := range d.Groups {
		for _, m := range g.Members {
			groups[m] = append(groups[m], g.ID)
		}
	}
	passwords, err := a.opts.Store.PasswordStates(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	out := []userView{}
	for _, u := range users {
		out = append(out, userView{
			ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Root: u.IsRoot, Disabled: !u.Active(),
			Groups: append([]string{}, groups[u.ID]...), Password: passwords[u.ID],
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) addUser(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
		// Invite e-mails the new user a link to choose a password.
		Invite bool `json:"invite"`
	}
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target = in.Email
	c.event.Details = map[string]any{"invite": in.Invite}
	if _, err := mail.ParseAddress(in.Email); err != nil || strings.ContainsAny(in.Email, "<> ") {
		badRequest(w, errors.New("enter a plain e-mail address"))
		return
	}
	u, err := a.opts.Store.CreateUser(r.Context(), in.Email, strings.TrimSpace(in.DisplayName))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.opts.Logger.Info("user added", "user", u.ID)
	if in.Invite {
		if _, err := a.opts.Auth.SendPasswordLink(r.Context(), u); err != nil {
			a.opts.Logger.Error("could not send an invitation", "user", u.ID, "err", err)
			writeError(w, http.StatusBadGateway, "the user was added, but the invitation could not be e-mailed; check the SMTP settings and send it again")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": u.ID})
}

// sendPasswordLink e-mails a user a one-time link to choose a password: an invitation
// if they have none, otherwise a reset. The link is never returned to the administrator.
// Only root may send one to someone who holds administrative rights, since the link adds
// a way into that account that depends on nothing but its mailbox.
func (a *API) sendPasswordLink(w http.ResponseWriter, r *http.Request, c caller) {
	u, err := a.opts.Store.UserByID(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	c.event.Target = u.Email
	if !c.user.IsRoot && a.allowed(u, access.ActionAccessUI) {
		writeError(w, http.StatusForbidden, "only root can send a password link to an administrator")
		return
	}
	purpose, err := a.opts.Auth.SendPasswordLink(r.Context(), u)
	switch {
	case errors.Is(err, webauth.ErrRootPassword):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, webauth.ErrUserDisabled):
		writeError(w, http.StatusConflict, err.Error())
	case err != nil:
		a.opts.Logger.Error("could not send a password link", "user", u.ID, "err", err)
		writeError(w, http.StatusBadGateway, "the e-mail could not be sent; check the SMTP settings")
	default:
		c.event.Details = map[string]any{"purpose": purpose}
		writeJSON(w, http.StatusOK, map[string]string{"purpose": purpose})
	}
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Disabled *bool `json:"disabled"`
		Unlink   bool  `json:"unlinkSSO"`
		// ResetFactors removes the user's second factors, for someone who lost them all;
		// their next password sign-in asks for a new one.
		ResetFactors bool `json:"resetFactors"`
	}
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Details = map[string]any{"disabled": in.Disabled, "unlinkSSO": in.Unlink, "resetFactors": in.ResetFactors}
	id := r.PathValue("id")
	if in.ResetFactors {
		// Checked before any change, so a refused request changes nothing.
		target, err := a.opts.Store.UserByID(r.Context(), id)
		switch {
		case err != nil:
			a.fail(w, err)
			return
		case target.IsRoot:
			writeError(w, http.StatusForbidden, "root's second factors are reset from the server shell")
			return
		case !c.user.IsRoot && a.allowed(target, access.ActionAccessUI):
			writeError(w, http.StatusForbidden, "only root can reset an administrator's second factors")
			return
		}
	}
	if in.Disabled != nil {
		if id == c.user.ID && *in.Disabled {
			writeError(w, http.StatusConflict, "you cannot disable yourself")
			return
		}
		if target, err := a.opts.Store.UserByID(r.Context(), id); err != nil {
			a.fail(w, err)
			return
		} else if target.IsRoot {
			writeError(w, http.StatusForbidden, "the root account cannot be disabled here")
			return
		}
		if err := a.opts.Store.SetUserDisabled(r.Context(), id, *in.Disabled); err != nil {
			a.fail(w, err)
			return
		}
	}
	if in.Unlink {
		if err := a.opts.Store.UnlinkIdentities(r.Context(), id); err != nil {
			a.fail(w, err)
			return
		}
	}
	if in.ResetFactors {
		if err := a.opts.Store.ResetFactors(r.Context(), id); err != nil {
			a.fail(w, err)
			return
		}
		a.opts.Logger.Warn("second factors reset by an administrator", "user", id, "by", c.user.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// userAccess lists the shared tools a user may call, and why: the reverse lookup
// "what can this person use?".
func (a *API) userAccess(w http.ResponseWriter, r *http.Request, _ caller) {
	id := r.PathValue("id")
	type row struct {
		Server    string   `json:"server"`
		Tool      string   `json:"tool"`
		AllowedBy []string `json:"allowedBy"`
	}
	out := []row{}
	for srv, tools := range a.opts.Pool.Tools() {
		for _, t := range tools {
			d := a.opts.Rules.Explain(id, access.ActionCallTool, access.ToolResource(srv, t.Name))
			if d.Allowed {
				out = append(out, row{Server: srv, Tool: t.Name, AllowedBy: d.AllowedBy})
			}
		}
	}
	var perUser []string
	for _, c := range a.opts.Pool.Configs() {
		if c.PerUser() && a.opts.Rules.CanUseServer(id, c.Name) {
			perUser = append(perUser, c.Name)
		}
	}
	slices.SortFunc(out, func(x, y row) int { return strings.Compare(x.Server+"/"+x.Tool, y.Server+"/"+y.Tool) })
	slices.Sort(perUser)
	writeJSON(w, http.StatusOK, map[string]any{"tools": out, "perUserServers": perUser})
}

// tokenRow describes a personal access token, never including the token itself.
type tokenRow struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  time.Time  `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
}

func (a *API) tokenRow(t store.PersonalToken) tokenRow {
	exp := t.ExpiresAt
	if a.opts.Tokens != nil {
		exp = a.opts.Tokens.Expiry(t)
	}
	return tokenRow{ID: t.ID, Name: t.Name, CreatedAt: t.CreatedAt, ExpiresAt: exp, LastUsedAt: t.LastUsedAt}
}

// userTokens lists a user's personal access tokens, with the lifetimes new tokens may
// have.
func (a *API) userTokens(w http.ResponseWriter, r *http.Request, _ caller) {
	list, err := a.opts.Store.PersonalTokens(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	rows := make([]tokenRow, 0, len(list))
	for _, t := range list {
		rows = append(rows, a.tokenRow(t))
	}
	out := map[string]any{"enabled": false, "tokens": rows}
	if a.opts.Tokens != nil && a.opts.Tokens.Enabled() {
		days := a.opts.Tokens.Days()
		def := days[len(days)-1]
		if slices.Contains(days, tokens.DefaultDays) {
			def = tokens.DefaultDays
		}
		out["enabled"], out["days"], out["defaultDays"], out["mcpUrl"] = true, days, def, a.opts.Tokens.MCPURL()
	}
	writeJSON(w, http.StatusOK, out)
}

// issueUserToken issues a personal access token for a user and returns it once, for
// the administrator to hand over with the MCP URL. Issuing one for another user with
// administrative rights is reserved for root, as the issuer can act as that user and
// would otherwise gain what that user may do. Administrators may issue tokens for
// themselves: such a token acts with their own access and opens only the MCP endpoint,
// not the admin console, so it adds nothing they could not already do. Resetting their
// password or second factors revokes it, like any of their tokens.
func (a *API) issueUserToken(w http.ResponseWriter, r *http.Request, c caller) {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Details = map[string]any{"name": in.Name, "days": in.Days}
	if a.opts.Tokens == nil || !a.opts.Tokens.Enabled() {
		writeError(w, http.StatusConflict, tokens.ErrTurnedOff.Error())
		return
	}
	target, err := a.opts.Store.UserByID(r.Context(), r.PathValue("id"))
	switch {
	case err != nil:
		a.fail(w, err)
		return
	case target.IsRoot:
		writeError(w, http.StatusConflict, "the root account cannot have personal access tokens")
		return
	case !target.Active():
		writeError(w, http.StatusConflict, "the user is disabled")
		return
	case !c.user.IsRoot && target.ID != c.user.ID && a.hasAdminRights(target):
		a.fail(w, errRootOnly("only root can issue tokens for other users with administrative rights"))
		return
	}
	t, token, err := a.opts.Tokens.Issue(r.Context(), target.ID, in.Name, in.Days)
	switch {
	case errors.Is(err, tokens.ErrInvalidName), errors.Is(err, tokens.ErrInvalidDays):
		badRequest(w, err)
	case errors.Is(err, store.ErrTokenLimit):
		writeError(w, http.StatusConflict, "this user already has the maximum number of tokens; revoke one first")
	case errors.Is(err, store.ErrNotFound): // disabled meanwhile
		writeError(w, http.StatusConflict, "the user is disabled")
	case err != nil:
		a.fail(w, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"token": token, "mcpUrl": a.opts.Tokens.MCPURL(), "info": a.tokenRow(t)})
	}
}

// hasAdminRights reports whether u holds any administrative action.
func (a *API) hasAdminRights(u store.User) bool {
	for _, act := range access.KnownActions {
		if strings.HasPrefix(act, "admin:") && a.allowed(u, act) {
			return true
		}
	}
	return false
}

// revokeUserToken revokes one of a user's personal access tokens, e.g. one that leaked,
// without disabling the user.
func (a *API) revokeUserToken(w http.ResponseWriter, r *http.Request, _ caller) {
	if err := a.opts.Store.DeletePersonalToken(r.Context(), r.PathValue("id"), r.PathValue("token")); err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// toolAccess lists who may call a tool: the reverse lookup "who can use this?".
func (a *API) toolAccess(w http.ResponseWriter, r *http.Request, _ caller) {
	srv, tool := r.PathValue("server"), r.PathValue("tool")
	users, err := a.opts.Store.ListUsers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	type row struct {
		ID        string   `json:"id"`
		Email     string   `json:"email"`
		AllowedBy []string `json:"allowedBy"`
	}
	out := []row{}
	for _, u := range users {
		if !u.Active() || u.IsRoot {
			continue
		}
		var allowed bool
		var by []string
		if tool == upstream.ConnectTool {
			allowed = a.opts.Rules.CanUseTool(u.ID, mcpproxy.Entry{Server: srv, Original: tool})
		} else {
			d := a.opts.Rules.Explain(u.ID, access.ActionCallTool, access.ToolResource(srv, tool))
			allowed, by = d.Allowed, d.AllowedBy
		}
		if allowed {
			out = append(out, row{ID: u.ID, Email: u.Email, AllowedBy: by})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// --- identity providers ---

type providerView struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"clientId"`
	Enabled  bool   `json:"enabled"`
}

func (a *API) listProviders(w http.ResponseWriter, r *http.Request, _ caller) {
	ps, err := a.opts.Store.Providers(r.Context(), false)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := []providerView{}
	for _, p := range ps {
		out = append(out, providerView{ID: p.ID, Kind: p.Kind, Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID, Enabled: p.Enabled})
	}
	writeJSON(w, http.StatusOK, out)
}

type providerInput struct {
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	Tenant       string `json:"tenant"`
	Issuer       string `json:"issuer"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"` // empty keeps the stored secret on update
	Enabled      bool   `json:"enabled"`
}

// trustChange reports whether an update changes whom a provider vouches for. Anyone
// signing in through an enabled provider can be linked to an existing account by e-mail,
// so only root may add providers, enable them or change their issuer or client.
func trustChange(old store.Provider, in store.ProviderInput, newSecret bool) bool {
	return old.Kind != in.Kind || old.Issuer != in.Issuer || old.ClientID != in.ClientID || newSecret ||
		(!old.Enabled && in.Enabled)
}

func (a *API) saveProvider(w http.ResponseWriter, r *http.Request, c caller) {
	var in providerInput
	if err := readJSON(r, &in); err != nil {
		badRequest(w, err)
		return
	}
	c.event.Target = strings.TrimSpace(in.Name)
	c.event.Details = map[string]any{"kind": in.Kind, "enabled": in.Enabled, "newSecret": in.ClientSecret != ""}
	issuer, err := webauth.IssuerFor(in.Kind, in.Tenant, in.Issuer, false)
	if err != nil {
		badRequest(w, err)
		return
	}
	if strings.TrimSpace(in.Name) == "" || in.ClientID == "" {
		badRequest(w, errors.New("name and client ID are required"))
		return
	}
	pi := store.ProviderInput{Kind: in.Kind, Name: strings.TrimSpace(in.Name), Issuer: issuer, ClientID: in.ClientID, Enabled: in.Enabled}
	if in.ClientSecret != "" {
		pi.SealSecret = func(id string) []byte { return a.opts.SealProviderSecret(id, in.ClientSecret) }
	}
	id := r.PathValue("id")
	const trustMessage = "only root can add identity providers or change whom they trust; you may rename or disable them"
	if !c.user.IsRoot && id == "" {
		writeError(w, http.StatusForbidden, trustMessage)
		return
	}
	var checks []func(store.Provider) error
	if !c.user.IsRoot {
		checks = append(checks, func(old store.Provider) error {
			if trustChange(old, pi, in.ClientSecret != "") {
				return errRootOnly(trustMessage)
			}
			return nil
		})
	}
	if id == "" {
		if in.ClientSecret == "" {
			badRequest(w, errors.New("client secret is required"))
			return
		}
		p, err := a.opts.Store.CreateProvider(r.Context(), pi)
		if err != nil {
			a.fail(w, err)
			return
		}
		id = p.ID
	} else if err := a.opts.Store.UpdateProvider(r.Context(), id, pi, checks...); err != nil {
		a.fail(w, err)
		return
	}
	a.opts.Logger.Info("identity provider saved", "provider", id)
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "redirectUri": a.opts.Auth.SSOCallbackURL()})
}

func (a *API) deleteProvider(w http.ResponseWriter, r *http.Request, _ caller) {
	if err := a.opts.Store.DeleteProvider(r.Context(), r.PathValue("id")); err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
