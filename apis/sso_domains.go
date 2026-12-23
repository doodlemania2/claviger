package apis

import (
	"context"
	"errors"
	"net/http"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"github.com/doodlemania2/claviger/core"
	"github.com/doodlemania2/claviger/sso"
)

// Fork-local (Claviger #92): the domain claim routes of inbound single sign-on.

func ssoDomainJSON(rec *core.Record) map[string]any {
	domain := rec.GetString("domain")
	out := map[string]any{
		"id":            rec.Id,
		"org":           rec.GetString("org"),
		"connection":    rec.GetString("connection"),
		"domain":        domain,
		"status":        rec.GetString("status"),
		"verifiedAt":    rec.GetDateTime("verifiedAt"),
		"lastCheckedAt": rec.GetDateTime("lastCheckedAt"),
		"created":       rec.GetDateTime("created"),
	}

	missing := !rec.GetDateTime("missingSince").IsZero()

	if missing {
		m := map[string]any{"since": rec.GetDateTime("missingSince"), "warnings": rec.GetInt("warnings"), "lapsesAt": nil}
		if at := sso.DomainLapsesAt(rec); !at.IsZero() {
			m["lapsesAt"] = at.UTC()
		}

		out["missing"] = m
	}

	if at := rec.GetDateTime("lapsedAt"); !at.IsZero() {
		out["lapsedAt"] = at
	}

	if missing || rec.GetString("status") != core.SSODomainVerified {
		out["verification"] = map[string]any{
			"type":  "TXT",
			"name":  domain,
			"alt":   sso.ChallengeLabel + domain,
			"value": sso.VerificationValue(rec.GetString("token")),
		}
	}

	return out
}

func ssoFindDomain(e *core.RequestEvent, org *core.Record) (*core.Record, error) {
	rec, err := e.App.FindRecordById(core.CollectionNameSSODomains, e.Request.PathValue("did"))
	if err != nil || rec.GetString("org") != org.Id {
		return nil, e.NotFoundError("Domain not found.", nil)
	}

	return rec, nil
}

func ssoDomainsList(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	recs, err := e.App.FindRecordsByFilter(core.CollectionNameSSODomains, "org={:org}", "domain", 0, 0, dbx.Params{"org": org.Id})
	if err != nil {
		return e.InternalServerError("", err)
	}

	items := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		items = append(items, ssoDomainJSON(r))
	}

	return e.JSON(http.StatusOK, map[string]any{"items": items})
}

func ssoDomainsCreate(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	var body struct {
		Domain     string `json:"domain"`
		Connection string `json:"connection"`
	}
	if err := e.BindBody(&body); err != nil {
		return e.BadRequestError("Failed to read the request data.", err)
	}

	rec, err := sso.CreateDomain(e.App, auditContext(e), org, body.Connection, body.Domain)
	if err != nil {
		return ssoErr(e, err)
	}

	return e.JSON(http.StatusOK, ssoDomainJSON(rec))
}

func ssoDomainsVerify(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	rec, err := ssoFindDomain(e, org)
	if err != nil {
		return err
	}

	verified, err := sso.CheckDomain(e.App, auditContext(e), rec)
	if err != nil {
		return ssoErr(e, err)
	}

	out := ssoDomainJSON(rec)
	out["verified"] = verified && out["missing"] == nil

	return e.JSON(http.StatusOK, out)
}

func ssoDomainsDelete(e *core.RequestEvent) error {
	org, _, err := ssoManager(e)
	if err != nil {
		return err
	}

	rec, err := ssoFindDomain(e, org)
	if err != nil {
		return err
	}

	if err := e.App.WithContext(auditContext(e)).Delete(rec); err != nil {
		return e.BadRequestError(err.Error(), nil)
	}

	return e.NoContent(http.StatusNoContent)
}

// bindSSODomainRecheck registers the daily job: the verified claims, the roles
// that rest on withheld groups, and keys that are not sealed yet. It is a shared job: with several replicas one of them runs it.
func bindSSODomainRecheck(app core.App) {
	app.Cron().Add(sso.DomainRecheckCronID, sso.DomainRecheckCronExpr, func() {
		ctx := core.WithAuditContext(context.Background(), core.AuditActor{Type: core.AuditActorTypeSystem}, "")

		if err := errors.Join(
			sso.RecheckDomains(app, ctx, time.Now()),
			sso.DropWithheldRoles(app, ctx, time.Now()),
			sso.SealSAMLKeys(app, ctx),
		); err != nil {
			app.Logger().Error("The daily single sign-on job failed", "error", err.Error())
		}
	})
}
