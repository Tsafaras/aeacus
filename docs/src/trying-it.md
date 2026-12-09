# Trying it by hand

`demo/` is a host to try the ways to sign in by hand, on this machine only: a Leptos site rendered
by an axum server that also serves the API under `/auth/v1` (one origin, `http://localhost:3000`),
and a desktop app (Tauri 2, `demo/src-tauri/`) that opens the same pages. The pages are HTML forms
posted to the server, which calls the API and keeps the session in `HttpOnly` cookies, the crate's
(`cookies::SessionCookies`: its layer is in front of the pages, renews the session, hands a server
function its access token and holds a form's `POST` to the site's own origin; the API under
`/auth/v1` takes the cookies too; signing out is `SessionCookies::sign_out`). But for a
passkey's prompt, the pages work without JavaScript, and hydrated (wasm) they submit without a reload.
The signing key is made at each start, so an access token of an earlier run is refused.

```sh
cargo xtask init                # demo/.env from demo/.env.example: the values it has are kept, what only it has goes last
cargo xtask dev                 # PostgreSQL, Mailpit (http://localhost:58025), then the site, rebuilt on change, until Ctrl-C
cargo run -p aeacus-demo-app    # the app, in another terminal, once the site is up
cargo xtask dev --stop          # done: the services and their data removed
```

`cargo xtask dev` is `docker compose up -d --wait` and `cargo leptos watch` in `demo/` (`cargo install
cargo-leptos`, `rustup target add wasm32-unknown-unknown`), after `init` if there is no `demo/.env`,
which is local and ignored by git; `--stop` is `docker compose down -v`.

Sign in with any made-up address (`demo@example.test`): the code or the link is in Mailpit. A link
is traded where it was asked for, with the PKCE verifier kept in that browser's cookie; in the app,
paste the link into the magic link page rather than opening it from Mailpit in a browser.

The session page lists the user's sessions (`GET /session`), the newest first, and marks this
browser's. To have more than one, sign in again in a second browser, or in the desktop app beside
the website. Each has "End it" (`DELETE /session/{id}`), and the page "End all the others"
(`DELETE /session?scope=others`, off while there is no other); this one's own button is "Sign out",
which asks no proof. The API refuses
either without a fresh proof (`insufficient_user_authentication`), and the page then does what an
app would: it e-mails a code at once and asks for it, and with the code typed it proves the user
again and ends what was asked, in one step (a passkey does the same, hydrated). A user with a
second step makes that one on its page first, and asks again. After a proof the buttons work for
five minutes unasked. The demo keeps a session's device
name and address (`session_device_name`, `session_address`): the server functions pass the
browser's `User-Agent` on to the API, and, having no proxy in front, the server writes the
connection's address into the header it tells aeacus to trust (`x-demo-client-address`), over
whatever a client sent under that name. On this machine every address is `127.0.0.1`, and the
desktop app's web view names no browser, so it is listed as `macOS`. With the name kept, a sign-in from a
browser none of the user's other sessions is on e-mails the user (`new_device`), as does a wrong
authenticator code: the notices of a suspicious attempt, on as they are by default.

The second step is offered: on the authenticator app page, signed in, prove yourself again with a
code e-mailed to you (asked for and sent with your access token, so it comes at once, even just after
signing up; past the hour's e-mails the page says how long to wait), turn it on, scan the QR code (drawn as SVG in the
server) or type the secret into an authenticator app, and type its first code: the recovery codes
are shown once. Signing in then asks for a code or a recovery code after the e-mail. The page also
makes new recovery codes and turns it off. Its secrets are encrypted under a key made at the first
start and kept in `demo/target/totp.key`, so an app's entry outlives a restart.

Passkeys are on, with the site's id `localhost` and the origin `http://localhost:3000` (WebAuthn Level
3 section 4 allows `http` for the host `localhost`): open the site as `localhost`, not `127.0.0.1`. On
the passkeys page, signed in, prove yourself again with an e-mailed code, name the passkey and add it:
the browser's prompt makes it on the device (Touch ID or iCloud Keychain on macOS, or a phone). Sign
out, then "Sign in with a passkey" on the e-mailed code page: no address is asked, and the token has
`amr` `pop` and `acr`. The passkeys page also names one again and removes one (after a fresh proof,
never your last way in). The prompt is asked by the hydrated wasm, through `web-sys` and
`PublicKeyCredential.parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON`
(Chrome 129, Firefox 119, Safari 18.4); the options come from, and the device's answer goes to, the
demo's server functions, which call the API with the session's cookies. Without JavaScript the page
says passkeys need it, and the rest works. The desktop app offers none: on macOS a passkey needs a
real domain and the app's associated domains, so its web view refuses and the page says so.

A provider (Google, GitLab, GitHub) is on when `demo/.env` has its `_CLIENT_ID` and `_CLIENT_SECRET`
(`GOOGLE_`, `GITLAB_`, `GITHUB_`), of an OAuth client of your own with the redirect URI
`http://localhost:3000/auth/v1/oidc/{google|gitlab|github}/callback` (`demo/.env.example` says where
each is made); no client's secret is in the repository. The providers page is links to
`/auth/v1/oidc/{provider}/start` and nothing else, plain, with `?intent=again` to prove the user
again and with `?intent=link` to link the account: the server's `Landing` (`demo/src/server.rs`)
keeps the session in those cookies, or shows the refusal on the page. GitHub issues no ID token, so
the demo names `Provider::weak_proof_again` for it; `Provider::gitlab` takes that proof itself. An account whose address no user has signs one up. The flow's cookies are
`Secure`: a browser must take those on `http://localhost` (Chrome and Firefox do), and Google refuses
to sign in inside an embedded web view, so not in the desktop app.
