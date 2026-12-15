package apis_test

import (
	"encoding/base64"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/doodlemania2/claviger/core"
)

// Fork-local tests for per-collection WebAuthn RP IDs (TDP-1076): a collection
// can bind its passkeys to its own domain while the ceremonies keep running on
// the Claviger host (related origin requests).

const (
	propertyRPID = "fedhome.app"
	otherRPID    = "chores.app"
)

func setCollectionRPID(t testing.TB, env *ceremonyEnv, rpID string) {
	t.Helper()

	users, err := env.app.FindCollectionByNameOrId("users")
	if err != nil {
		t.Fatal(err)
	}
	users.WebAuthn.RPID = rpID
	if err := env.app.Save(users); err != nil {
		t.Fatalf("set rpId %q: %v", rpID, err)
	}
}

func credentialRowByAuth(t testing.TB, env *ceremonyEnv, auth *softAuthenticator) *core.Record {
	t.Helper()

	row, err := env.app.FindFirstRecordByFilter(
		core.CollectionNameWebAuthnCredentials,
		"credentialId = {:id}",
		map[string]any{"id": base64.RawURLEncoding.EncodeToString(auth.credID)},
	)
	if err != nil {
		t.Fatalf("credential row not found: %v", err)
	}

	return row
}

func clearStoredRPId(t testing.TB, env *ceremonyEnv, row *core.Record) {
	t.Helper()

	row.Set("rpId", "")
	if err := env.app.SaveNoValidate(row); err != nil {
		t.Fatal(err)
	}
}

func TestWebAuthnRPIDRegisterStampsAndLogsIn(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)

	// the options carry the property's RP ID
	status, begin := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-begin",
		map[string]any{"password": totpPassword}, ceremonyUserToken)
	if status != http.StatusOK {
		t.Fatalf("register-begin: %d (%v)", status, begin)
	}
	if got := nested(t, begin, "options", "publicKey", "rp", "id"); got != propertyRPID {
		t.Fatalf("rp.id = %v, want %s", got, propertyRPID)
	}

	registerPasskey(t, env, auth, "phone")
	if got := credentialRowByAuth(t, env, auth).GetString("rpId"); got != propertyRPID {
		t.Fatalf("stored rpId = %q, want %s", got, propertyRPID)
	}

	// origin is still the Claviger host (ceremonyAppURL); only the RP ID hash differs
	status, body := loginWithPasskey(t, env, auth)
	if status != http.StatusOK {
		t.Fatalf("login: expected 200, got %d (%v)", status, body)
	}

	status, lb := env.do(http.MethodPost, loginBeginPath, map[string]any{"identity": ceremonyIdentity}, "")
	if status != http.StatusOK || nested(t, lb, "options", "publicKey", "rpId") != propertyRPID {
		t.Fatalf("login-begin rpId: %d %v", status, lb)
	}
}

func TestWebAuthnRPIDRegisterRejectsAssertionForAnotherRP(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)

	status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-begin",
		map[string]any{"password": totpPassword}, ceremonyUserToken)
	if status != http.StatusOK {
		t.Fatalf("register-begin: %d", status)
	}

	// an authenticator that scoped the credential to the instance default
	wrong := newSoftAuthenticator(t, ceremonyRPID)
	payload := wrong.attestation(t, challengeFrom(t, body), ceremonyAppURL)
	payload["sessionToken"] = sessionTokenFrom(t, body)
	status, _ = env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/register-finish", payload, ceremonyUserToken)
	if status == http.StatusCreated {
		t.Fatal("a credential for the wrong RP ID must not register")
	}
}

// A collection without its own rpId leaves the stamp empty ("the instance
// default"), so its credentials keep following the instance default.
func TestWebAuthnRPIDDefaultCollectionLeavesStampEmpty(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	auth := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, auth, "laptop")

	if got := credentialRowByAuth(t, env, auth).GetString("rpId"); got != "" {
		t.Fatalf("stored rpId = %q, want empty (instance default)", got)
	}

	// and it still signs in
	if status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/login-begin", map[string]any{"identity": ceremonyIdentity}, ""); status != http.StatusOK {
		t.Fatalf("login-begin = %d: %v", status, body)
	}
}

func TestWebAuthnRPIDSwitchOrphansCredentialAndFallsBackToDecoy(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, auth, "phone")

	setCollectionRPID(t, env, otherRPID)

	// login-begin no longer offers the old credential: it is the decoy now
	probe := mustLoginBegin(env, "192.0.2.30", ceremonyIdentity)
	if nested(t, probe, "options", "publicKey", "rpId") != otherRPID {
		t.Fatalf("expected the new RP ID in the options: %v", probe)
	}
	status, body := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/login-finish", map[string]any{
		"identity": ceremonyIdentity, "sessionToken": probe["sessionToken"],
	}, "")
	if status == http.StatusOK {
		t.Fatalf("the decoy token must not authenticate: %v", body)
	}

	// the old credential cannot sign in even if the client forces the ceremony
	if status, body := loginWithPasskey(t, env, auth); status == http.StatusOK {
		t.Fatalf("an orphaned credential signed in: %v", body)
	}

	// but it stays listed, labelled with its RP ID and flagged unusable
	items := listPasskeys(t, env)
	if len(items) != 1 || items[0]["rpId"] != propertyRPID || items[0]["usable"] != false {
		t.Fatalf("unexpected list: %v", items)
	}

	// switching back makes it usable again
	setCollectionRPID(t, env, propertyRPID)
	if status, body := loginWithPasskey(t, env, auth); status != http.StatusOK {
		t.Fatalf("expected the credential to work again, got %d (%v)", status, body)
	}
	if items := listPasskeys(t, env); items[0]["usable"] != true {
		t.Fatalf("expected usable=true: %v", items)
	}
}

func TestWebAuthnRPIDLegacyCredentialFollowsTheInstanceDefault(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	auth := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, auth, "old")
	clearStoredRPId(t, env, credentialRowByAuth(t, env, auth)) // a row from before the field existed

	if status, body := loginWithPasskey(t, env, auth); status != http.StatusOK {
		t.Fatalf("a legacy credential must keep working: %d (%v)", status, body)
	}
	items := listPasskeys(t, env)
	if items[0]["rpId"] != ceremonyRPID || items[0]["usable"] != true {
		t.Fatalf("a legacy credential lists the instance default RP ID: %v", items)
	}

	// once the collection has its own RP ID the legacy credential is not usable
	setCollectionRPID(t, env, propertyRPID)
	if status, _ := loginWithPasskey(t, env, auth); status == http.StatusOK {
		t.Fatal("a legacy credential must not sign in under a collection RP ID")
	}
}

func TestWebAuthnRPIDDiscoverableRespectsTheRule(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	enableDiscoverable(t, env)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, auth, "phone")

	challenge, session := discoverableBegin(t, env)
	payload := auth.assertion(t, challenge, ceremonyAppURL, ceremonyUserID)
	payload["sessionToken"] = session
	if status, body := env.do(http.MethodPost, discFinishURL, payload, ""); status != http.StatusOK {
		t.Fatalf("discoverable sign-in under the property RP: %d (%v)", status, body)
	}

	setCollectionRPID(t, env, otherRPID)
	challenge, session = discoverableBegin(t, env)
	payload = auth.assertion(t, challenge, ceremonyAppURL, ceremonyUserID)
	payload["sessionToken"] = session
	if status, _ := env.do(http.MethodPost, discFinishURL, payload, ""); status == http.StatusOK {
		t.Fatal("an orphaned credential signed in discoverably")
	}

	// a legacy (empty rpId) credential is not usable under a collection RP ID either
	setCollectionRPID(t, env, "")
	legacy := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, legacy, "legacy")
	clearStoredRPId(t, env, credentialRowByAuth(t, env, legacy))
	setCollectionRPID(t, env, propertyRPID)
	challenge, session = discoverableBegin(t, env)
	payload = legacy.assertion(t, challenge, ceremonyAppURL, ceremonyUserID)
	payload["sessionToken"] = session
	if status, _ := env.do(http.MethodPost, discFinishURL, payload, ""); status == http.StatusOK {
		t.Fatal("a legacy credential signed in discoverably under a collection RP ID")
	}
}

func TestWebAuthnRPIDStepUpRespectsTheRule(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, auth, "phone")

	if tok := stepUp(t, env, auth, ceremonyUserToken); tok == "" {
		t.Fatal("step-up with the usable credential failed")
	}

	setCollectionRPID(t, env, otherRPID)
	status, body := env.do(http.MethodPost, stepUpBeginURL, map[string]any{}, ceremonyUserToken)
	if status != http.StatusBadRequest {
		t.Fatalf("step-up begin with only orphaned credentials: expected 400, got %d (%v)", status, body)
	}
}

// A known identity whose credentials all belong to another RP must look exactly
// like an unknown identity and like a known identity with a usable credential.
func TestWebAuthnRPIDLoginBeginAntiEnumeration(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, auth, "phone")

	usable := mustLoginBegin(env, "192.0.2.40", ceremonyIdentity)
	unknown := mustLoginBegin(env, "192.0.2.40", "nobody@example.com")

	setCollectionRPID(t, env, otherRPID)
	sessionsBefore := countStoredSessions(env)
	foreign := mustLoginBegin(env, "192.0.2.40", ceremonyIdentity)
	unknown2 := mustLoginBegin(env, "192.0.2.40", "nobody@example.com")

	if !reflect.DeepEqual(shapeOf(foreign), shapeOf(unknown2)) {
		t.Fatalf("foreign-RP identity differs from unknown\nforeign: %v\nunknown: %v", shapeOf(foreign), shapeOf(unknown2))
	}
	// the usable response (under the old RP) has the same keys as the decoys
	keys := func(m map[string]any) []string {
		var out []string
		for _, l := range shapeOf(m) {
			out = append(out, l[:strings.Index(l, "=")])
		}
		return out
	}
	if !reflect.DeepEqual(keys(usable), keys(unknown)) || !reflect.DeepEqual(keys(foreign), keys(unknown)) {
		t.Fatal("response shapes differ between the three cases")
	}

	// no session is stored for the foreign-RP case (decoy), the token fails like a bad signature
	status, _ := env.do(http.MethodPost, "/api/collections/users/auth-with-webauthn/login-finish",
		map[string]any{"identity": ceremonyIdentity, "sessionToken": foreign["sessionToken"]}, "")
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400 for the decoy token, got %d", status)
	}
	if got := countStoredSessions(env); got != sessionsBefore {
		t.Fatalf("a session was stored for the foreign-RP decoy (%d -> %d)", sessionsBefore, got)
	}
}

func countStoredSessions(env *ceremonyEnv) int {
	n := 0
	for k := range env.app.Store().GetAll() {
		if strings.HasPrefix(k, "webauthn:session:") {
			n++
		}
	}

	return n
}

func TestWebAuthnRPIDResetStampsTheCurrentRPAndKeepsResetSemantics(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	oldAuth := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, oldAuth, "old")

	setCollectionRPID(t, env, propertyRPID)
	newAuth := newSoftAuthenticator(t, propertyRPID)

	token, err := resetUser(t, env).NewPasskeyResetToken()
	if err != nil {
		t.Fatal(err)
	}
	status, body := resetFinish(t, env, token, newAuth, "new phone")
	if status != http.StatusCreated {
		t.Fatalf("reset finish: %d (%v)", status, body)
	}

	// today's reset removes every credential of the account, whatever its RP
	rows := passkeyCredentialRows(t, env, ceremonyUserID)
	if len(rows) != 1 || rows[0].GetString("rpId") != propertyRPID {
		t.Fatalf("expected only the new credential stamped %s, got %d rows", propertyRPID, len(rows))
	}
	if status, body := loginWithPasskey(t, env, newAuth); status != http.StatusOK {
		t.Fatalf("login with the reset credential: %d (%v)", status, body)
	}
}

func TestWebAuthnRPIDTwoCollectionsKeepTheirOwnPasskeys(t *testing.T) {
	t.Parallel()

	// the same account holds a credential per RP; each RP signs in with its own
	env := newCeremonyEnv(t)
	defaultAuth := newSoftAuthenticator(t, ceremonyRPID)
	registerPasskey(t, env, defaultAuth, "claviger")

	setCollectionRPID(t, env, propertyRPID)
	propertyAuth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, propertyAuth, "fedhome")

	if status, _ := loginWithPasskey(t, env, defaultAuth); status == http.StatusOK {
		t.Fatal("the default-RP credential signed in under the property RP")
	}
	if status, body := loginWithPasskey(t, env, propertyAuth); status != http.StatusOK {
		t.Fatalf("property credential: %d (%v)", status, body)
	}

	items := listPasskeys(t, env)
	if len(items) != 2 {
		t.Fatalf("both credentials stay listed, got %d", len(items))
	}
}

// The credential row's stamp alone, not the RP ID hash, refuses a passkey that
// belongs to another RP ID: here the authenticator really is bound to this
// collection's RP ID (its assertion would verify), but the row is stamped as
// another property's, so the usable-scope rule must keep it out.
func TestWebAuthnRPIDStampAloneRefusesAnOtherwiseValidAssertion(t *testing.T) {
	t.Parallel()

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)
	auth := newSoftAuthenticator(t, propertyRPID)
	registerPasskey(t, env, auth, "phone")

	row := credentialRowByAuth(t, env, auth)
	row.Set("rpId", otherRPID)
	if err := env.app.SaveNoValidate(row); err != nil {
		t.Fatal(err)
	}

	if status, body := loginWithPasskey(t, env, auth); status == http.StatusOK {
		t.Fatalf("a credential stamped for another RP ID signed in: %v", body)
	}

	if status, body := env.do(http.MethodPost, stepUpBeginURL, map[string]any{}, ceremonyUserToken); status != http.StatusBadRequest {
		t.Fatalf("step-up begin with only a credential stamped for another RP ID: %d (%v)", status, body)
	}

	// control: with the stamp restored the very same assertion signs in
	row.Set("rpId", propertyRPID)
	if err := env.app.SaveNoValidate(row); err != nil {
		t.Fatal(err)
	}

	if status, body := loginWithPasskey(t, env, auth); status != http.StatusOK {
		t.Fatalf("control: the credential must sign in once the stamp matches: %d (%v)", status, body)
	}
}

// Two collections of one process, each with its own RP ID: each person signs in
// with their own passkey and with neither of the other collection's.
func TestWebAuthnRPIDTwoCollectionsAtOnce(t *testing.T) {
	t.Parallel()

	const (
		membersPassword = "members-pass-12345"
		membersEmail    = "member@example.com"
	)

	env := newCeremonyEnv(t)
	setCollectionRPID(t, env, propertyRPID)

	members := core.NewAuthCollection("members")
	members.WebAuthn.Enabled = true
	members.WebAuthn.RPID = otherRPID
	if err := env.app.Save(members); err != nil {
		t.Fatal(err)
	}

	member := core.NewRecord(members)
	member.SetEmail(membersEmail)
	member.SetPassword(membersPassword)
	member.SetVerified(true)
	if err := env.app.Save(member); err != nil {
		t.Fatal(err)
	}
	memberToken, err := member.NewAuthToken()
	if err != nil {
		t.Fatal(err)
	}

	usersAuth := newSoftAuthenticator(t, propertyRPID)
	membersAuth := newSoftAuthenticator(t, otherRPID)
	registerPasskey(t, env, usersAuth, "users phone")

	membersBase := "/api/collections/members/auth-with-webauthn/"
	status, begin := env.do(http.MethodPost, membersBase+"register-begin", map[string]any{"password": membersPassword}, memberToken)
	if status != http.StatusOK {
		t.Fatalf("members register-begin: %d (%v)", status, begin)
	}
	if got := nested(t, begin, "options", "publicKey", "rp", "id"); got != otherRPID {
		t.Fatalf("members rp.id = %v, want %s", got, otherRPID)
	}
	payload := membersAuth.attestation(t, challengeFrom(t, begin), ceremonyAppURL)
	payload["sessionToken"] = sessionTokenFrom(t, begin)
	payload["name"] = "members phone"
	if status, body := env.do(http.MethodPost, membersBase+"register-finish", payload, memberToken); status != http.StatusCreated {
		t.Fatalf("members register-finish: %d (%v)", status, body)
	}

	membersLogin := func(auth *softAuthenticator) int {
		t.Helper()

		status, lb := env.do(http.MethodPost, membersBase+"login-begin", map[string]any{"identity": membersEmail}, "")
		if status != http.StatusOK {
			t.Fatalf("members login-begin: %d (%v)", status, lb)
		}
		if got := nested(t, lb, "options", "publicKey", "rpId"); got != otherRPID {
			t.Fatalf("members login rpId = %v, want %s", got, otherRPID)
		}
		p := auth.assertion(t, challengeFrom(t, lb), ceremonyAppURL, member.Id)
		p["sessionToken"] = sessionTokenFrom(t, lb)
		p["identity"] = membersEmail
		status, _ = env.do(http.MethodPost, membersBase+"login-finish", p, "")

		return status
	}

	if status, body := loginWithPasskey(t, env, usersAuth); status != http.StatusOK {
		t.Fatalf("users sign-in with its own passkey: %d (%v)", status, body)
	}
	if status := membersLogin(membersAuth); status != http.StatusOK {
		t.Fatalf("members sign-in with its own passkey: %d", status)
	}

	if status, _ := loginWithPasskey(t, env, membersAuth); status == http.StatusOK {
		t.Fatal("users signed in with the members passkey")
	}
	if status := membersLogin(usersAuth); status == http.StatusOK {
		t.Fatal("members signed in with the users passkey")
	}
}
