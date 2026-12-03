// An invented identity provider, "Lanternfield ID", served by the rig under /idp, for the enterprise
// single sign-on scene: OpenID Connect discovery, a key set, an authorize page with a sign-in form and a
// token endpoint that issues RS256-signed ID tokens. Authorization code flow with PKCE (S256) only.
// It is a stage prop: one client, the people it is given, no sessions.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";

export interface IdpPerson {
    sub: string;
    name: string;
    email: string;
    groups: string[];
}

interface Grant {
    redirectUri: string;
    nonce: string;
    challenge: string;
    person: IdpPerson;
    expires: number;
}

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c] as string);
const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");

export const IDP_NAME = "Lanternfield ID";

export class Idp {
    readonly issuer: string;
    /** The client Claviger is registered as at this provider. */
    readonly client = { id: "claviger-finch", secret: randomBytes(18).toString("base64url") };
    people: IdpPerson[] = [];
    private readonly key: KeyObject;
    private readonly kid = randomBytes(6).toString("hex");
    private grants = new Map<string, Grant>();

    constructor(rigUrl: string) {
        this.issuer = `${rigUrl}/idp`;
        this.key = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    }

    /** Handles a request under /idp; returns false when the path is not the provider's. */
    async handle(req: IncomingMessage, res: ServerResponse, u: URL, body: () => Promise<string>): Promise<boolean> {
        const json = (status: number, v: unknown) => res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify(v));
        const p = u.pathname.slice("/idp".length);
        if (p === "/.well-known/openid-configuration") {
            json(200, {
                issuer: this.issuer,
                authorization_endpoint: `${this.issuer}/authorize`,
                token_endpoint: `${this.issuer}/token`,
                jwks_uri: `${this.issuer}/jwks`,
                response_types_supported: ["code"],
                subject_types_supported: ["public"],
                id_token_signing_alg_values_supported: ["RS256"],
                token_endpoint_auth_methods_supported: ["client_secret_basic"],
                code_challenge_methods_supported: ["S256"],
                scopes_supported: ["openid", "email", "profile", "groups"],
            });
            return true;
        }
        if (p === "/jwks") {
            const jwk = createPublicKey(this.key).export({ format: "jwk" });
            json(200, { keys: [{ ...jwk, kid: this.kid, use: "sig", alg: "RS256" }] });
            return true;
        }
        if (p === "/authorize" && req.method === "GET") {
            const q = u.searchParams;
            const problem =
                q.get("client_id") !== this.client.id
                    ? "unknown client"
                    : q.get("response_type") !== "code"
                      ? "only the code flow"
                      : q.get("code_challenge_method") !== "S256" || !q.get("code_challenge")
                        ? "PKCE (S256) is required"
                        : !(q.get("scope") || "").split(" ").includes("openid")
                          ? "the openid scope is required"
                          : "";
            if (problem) {
                res.writeHead(400, { "Content-Type": "text/plain" }).end(problem);
                return true;
            }
            res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(this.signInPage(q));
            return true;
        }
        if (p === "/authorize" && req.method === "POST") {
            const f = new URLSearchParams(await body());
            const person = this.people.find((x) => x.email.toLowerCase() === (f.get("email") || "").trim().toLowerCase());
            if (!person || !f.get("password")) {
                res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" }).end(this.signInPage(f, "That account and password do not match."));
                return true;
            }
            const code = randomBytes(24).toString("base64url");
            this.grants.set(code, {
                redirectUri: f.get("redirect_uri") || "",
                nonce: f.get("nonce") || "",
                challenge: f.get("code_challenge") || "",
                person,
                expires: Date.now() + 60_000,
            });
            const back = new URL(f.get("redirect_uri") || "");
            back.searchParams.set("code", code);
            back.searchParams.set("state", f.get("state") || "");
            res.writeHead(302, { Location: back.toString() }).end();
            return true;
        }
        if (p === "/token" && req.method === "POST") {
            const [id, secret] = Buffer.from((req.headers.authorization || "").replace(/^Basic /, ""), "base64")
                .toString("utf8")
                .split(":")
                .map((s) => decodeURIComponent(s || ""));
            if (id !== this.client.id || secret !== this.client.secret) {
                json(401, { error: "invalid_client" });
                return true;
            }
            const f = new URLSearchParams(await body());
            const code = f.get("code") || "";
            const g = this.grants.get(code);
            this.grants.delete(code);
            const challenge = createHash("sha256")
                .update(f.get("code_verifier") || "")
                .digest("base64url");
            if (!g || g.expires < Date.now() || g.redirectUri !== f.get("redirect_uri") || g.challenge !== challenge) {
                json(400, { error: "invalid_grant" });
                return true;
            }
            json(200, { token_type: "Bearer", access_token: randomBytes(24).toString("base64url"), expires_in: 300, id_token: this.idToken(g) });
            return true;
        }
        return false;
    }

    private idToken(g: Grant): string {
        const now = Math.floor(Date.now() / 1000);
        const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: this.kid }));
        const claims = b64url(
            JSON.stringify({
                iss: this.issuer,
                sub: g.person.sub,
                aud: this.client.id,
                iat: now,
                exp: now + 300,
                nonce: g.nonce,
                email: g.person.email,
                email_verified: true,
                name: g.person.name,
                groups: g.person.groups,
            }),
        );
        return `${header}.${claims}.${b64url(sign("sha256", Buffer.from(`${header}.${claims}`), this.key))}`;
    }

    private signInPage(q: URLSearchParams, error = ""): string {
        const keep = ["client_id", "redirect_uri", "state", "nonce", "code_challenge", "code_challenge_method", "scope", "response_type"]
            .map((k) => `<input type="hidden" name="${k}" value="${esc(q.get(k) || "")}">`)
            .join("");
        const hint = q.get("login_hint") || q.get("email") || "";
        const field = "display:block;width:100%;box-sizing:border-box;margin:6px 0 16px;padding:10px 12px;font-size:17px;border:1px solid #cbd5e1;border-radius:6px";
        return `<!doctype html><html><head><meta charset="utf-8"><title>${IDP_NAME}</title></head>
<body style="margin:0;font-family:system-ui,sans-serif;background:#1c1917;color:#1c1917">
<header style="padding:18px 28px;color:#fbbf24;font-size:22px;font-weight:700;letter-spacing:.02em">&#9679; ${IDP_NAME} <span style="color:#d6d3d1;font-weight:400;font-size:14px">an invented identity provider for this demo</span></header>
<main style="max-width:420px;margin:40px auto;background:#fff;padding:28px 32px;border-radius:10px;font-size:17px">
<h2 style="margin-top:0">Sign in to Finch &amp; Co</h2>
<p style="color:#57534e;margin-top:-6px">Your work account</p>
${error ? `<p role="alert" style="color:#b91c1c">${esc(error)}</p>` : ""}
<form method="post" action="/idp/authorize">${keep}
<label>Work email<input name="email" type="email" value="${esc(hint)}" style="${field}"></label>
<label>Password<input name="password" type="password" style="${field}"></label>
<button type="submit" style="width:100%;padding:12px;font-size:17px;font-weight:600;background:#b45309;color:#fff;border:0;border-radius:6px">Sign in</button>
</form></main></body></html>`;
    }
}
