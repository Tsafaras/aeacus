# Trying it by hand

`demo/` is a host to try every way to sign in, on this machine only: a Leptos
site rendered by an axum server, which also serves the API under `/auth/v1`, and
a desktop app (Tauri 2) that opens the same pages. Its session is in the crate's
own cookies.

```sh
cargo xtask init                # demo/.env from demo/.env.example, keeping the values it has
cargo xtask dev                 # PostgreSQL, Mailpit, then the site, rebuilt on change, until Ctrl-C
cargo run -p aeacus-demo-app    # the desktop app, in another terminal, once the site is up
cargo xtask dev --stop          # the services and their data removed
```

It needs Docker, `cargo install cargo-leptos` and
`rustup target add wasm32-unknown-unknown`. The site is at
`http://localhost:3000`, and its e-mails are in Mailpit, at
`http://localhost:58025`.

- **Codes and links**: sign in with any made-up address (`demo@example.test`). A
  link is traded in the browser that asked for it; in the desktop app, paste it
  into the magic link page.
- **What the e-mails say**: `demo/aeacus.toml` has the site's settings, and the
  e-mails with an example of each
  [size of change](emails.md#three-sizes-of-change), to take the `#` off. Saved,
  the site starts again by itself. A file of your own that it names is read at
  the next start.
- **Their language**: that of your browser at the first sign-in, and then yours
  to pick on the session page. To see Greek, put it first in the browser's
  languages and sign in with a new address.
- **By invitation**: name who may sign up in `INVITED`, in `demo/.env`, and
  start the site again. Anyone else is told the same and gets no e-mail. The
  list is read at each request, so an address is invited, or no more, as you
  save it.
- **Who you are**: the session page says who is signed in, and by which ways.
  Linking a provider's account ends there.
- **The way in last used**: sign out, and the first page marks the one you
  signed in with, as the providers' page does the provider. A private window has
  none.
- **Sessions**: sign in from a second browser to have two; again in the same
  one, and the new session takes the old one's place. Ending one asks for a
  fresh proof first, which then holds for five minutes. Devices' names and
  addresses are kept, so a new browser e-mails the user a notice.
- **The second step**: turn it on from the authenticator app page. Its secrets'
  key is kept in `demo/target/totp.key`, so they outlive a restart. The signing
  key does not: an access token of an earlier run is refused.
- **Passkeys**: open the site as `localhost`, not `127.0.0.1`. They need
  JavaScript (Chrome 129, Firefox 119, Safari 18.4), and the desktop app has
  none. One is taken wherever a fresh proof is asked, and where the app's code
  is, since it is [two factors by itself](holds/passkeys.md).
- **Providers**: Google, GitLab and GitHub are each on when `demo/.env` has
  their client's id and secret; `demo/.env.example` says where to make one. The
  redirect URI is
  `http://localhost:3000/auth/v1/oidc/{google|gitlab|github}/callback`. Google
  refuses to sign in inside the desktop app, and to prove a user again needs
  [more of its client](holds/oidc.md#the-weaker-proof).
