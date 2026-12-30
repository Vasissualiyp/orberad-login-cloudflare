# orberad-login-cloudflare

<img src="docs/orberad.svg" align="right" width="72" alt="The logo of Orberad">

Sign in to the web page of [Orberad](https://github.com/Vasissualiyp/orberad) with the Cloudflare Access login in front of it.
If your browser reaches the server through a Cloudflare Tunnel, you do not sign in a second time.

<img src="docs/screenshots/sign-in.png" width="660" alt="The login page with the button Continue with Cloudflare Access and, below it, pairing with a code from the host">

**Cloudflare terminates TLS.** It sees everything that passes through the tunnel: every page,
every message to and from your agents, every session cookie. Use this only if you accept that.

## What it does

- Checks the signed token that Access adds to every request: signature, issuer, audience, times
  and type.
- Lets in the users you have listed on the host, and nobody else.
- Signs in by itself when you open the login page, after you confirmed that kind of browser once.
- Leaves pairing with `orberad web pair` and the other sign-in methods alone, whatever happens to
  Cloudflare.

## What you need

- [Orberad](https://github.com/Vasissualiyp/orberad) with plugin interface 1.13 or newer (below 2).
- **Required:** the plugin [orberad-login-oidc](https://github.com/Vasissualiyp/orberad-login-oidc) (0.1 or newer, below 1), which
  checks the signatures. It need not be configured. When it is missing, disabled, broken or of
  another version, this method is off and nobody gets in by it.
- A Cloudflare account with a domain, and `cloudflared` running a tunnel on the host.
- A Cloudflare Access application covering the **whole host name**, not a path.
- `web.public_url` set to the address you open the server at.

## Install

1. [Install Orberad](https://github.com/Vasissualiyp/orberad#install).
2. Add the plugin it needs, then this one:

   ```sh
   orberad plugin add https://github.com/Vasissualiyp/orberad-login-oidc
   orberad plugin add https://github.com/Vasissualiyp/orberad-login-cloudflare
   ```

3. Add to `config.toml`. The team name is the first part of
   `example-team.cloudflareaccess.com`; the AUD tag is on the application's page in the Cloudflare
   dashboard.

   ```toml
   [web]
   public_url = "https://agents.example.com"

   [[web.listen]]
   address = "unix:/home/alice/.local/state/orberad/run/proxy.sock"
   trust = "proxy"
   identity_headers = ["cf-access-jwt-assertion"]
   proxy_hops = 1

   [plugins.login-cloudflare]
   team = "example-team"
   audience = "THE_AUD_TAG"
   ```

4. In the tunnel's `config.yml`:

   ```yaml
   ingress:
     - hostname: agents.example.com
       service: unix:/home/alice/.local/state/orberad/run/proxy.sock
     - service: http_status:404
   ```

5. Restart the server (`orberad web restart`) and `cloudflared`.
6. Check it: `orberad login-cloudflare check`. Fix every `fail` line (`keys` fails while the public
   keys cannot be fetched from your team's address). It begins like this:

   ```
   ok    config      team example-team
   ok    oidc        login-oidc.jwt 1.0
   ok    listener    a proxy listener passes cf-access-jwt-assertion
   ```

   followed by lines on `public_url`, the keys and the listed identity.

Notes on the tunnel:

- Give the tunnel **its own listener**. `cloudflared` hands on the headers a client sends, so any
  other name in that `identity_headers` list (`remote-user` of a proxy plugin, say) could be made
  up by anyone who passes Access, and name any user to that plugin. `orberad login-cloudflare check`
  fails on such a listener.
- The server only answers requests whose `Host` is the one of `public_url` (others get 421).
  Cloudflare's documentation does not say which `Host` `cloudflared` sends to a `unix:` service
  when `httpHostHeader` is not set; the stand-in in the tests sends the visitor's host name. If
  pages through the tunnel answer 421, add `originRequest: {httpHostHeader: agents.example.com}`
  (the host of `public_url`) to the ingress rule.
- A request that reaches the server without Access has no token and is refused; the page then
  offers pairing.
- The socket can be reached by you alone, which is enough when `cloudflared` runs as you. A
  `cloudflared` that runs as another user needs a directory it can enter and a `group` on the
  listener; see "Behind a reverse proxy" in the documentation of orberad.

### From a checkout

Name the folder in the config file in place of `orberad plugin add`, then restart the server:

```toml
[plugins]
paths = ["~/src/orberad-login-oidc", "~/src/orberad-login-cloudflare"]
```

### Update, switch off, remove

```sh
orberad plugin update login-cloudflare      # for a plugin added from git
orberad plugin disable login-cloudflare     # `orberad plugin enable login-cloudflare` turns it on again
orberad plugin remove login-cloudflare      # keeps your settings; --purge deletes its stored data too
orberad web restart                    # after any of these
```

A checkout named in `[plugins] paths` is updated with `git pull` and removed by taking it out of the
file. More: [plugins in Orberad](https://github.com/Vasissualiyp/orberad/blob/main/docs/plugins.md).

## Use it: the first sign-in

The login page offers this method only once at least one identity is listed for it, so with nobody
listed it shows only pairing. An identity is `https://example-team.cloudflareaccess.com` followed
by a space and Cloudflare's user ID. You do not have to look that ID up:

1. Set the section and the listener, run `orberad login-cloudflare check` and restart the server.
2. Run `orberad web login try login-cloudflare`. It shows the button for 10 minutes and lets nobody in.
   Open the site through Access and press the button. The sign-in is refused and noted.
3. Run `orberad login-cloudflare seen`. It prints the command that lists you. Run it **for your own
   identity only**: a row only says who signed in at Access.
4. Reload the page. It says the machine is new. Confirm it once with a code from `orberad web pair`,
   a passkey, or a password with its authenticator code. After that it signs in by itself. Each new
   kind of browser is confirmed once.

`orberad login-cloudflare check --token-stdin` does the same from a token you paste (the value of the
`Cf-Access-Jwt-Assertion` header): it says whether the token passes and prints the command. It needs
no running server.

**A server reachable from the internet needs a sign-in method before it starts**, and showing the
button is none. With no other method yet, run `orberad web login add password --totp` first (you can
remove it later), or list the identity that `check --token-stdin` names.

Cloudflare's user ID changes when a user is removed from the account and added again. Then sign in,
run `seen`, and list the new one.

With `confirm_new_machines = false` there is no confirmation, as when one sign-in at Access is all
you want: then any browser that carries your Access session is let in, and revoking a device keeps
out only that one kind of browser ([more](docs/security.md)).

After signing in, the page **Devices and sign-in** shows the session and the listed identity:

<img src="docs/screenshots/devices.png" width="660" alt="The Devices and sign-in page: this device is signed in as alice@example.com by Cloudflare Access">

The pictures were taken with the tests' stand-in for the tunnel and Access, and made-up data.

## Settings

The section is `[plugins.login-cloudflare]`. Without it the method is off. Every setting is changed
in the config files only: none can be changed from the web page, and a saved web setting is ignored.

| Setting | Meaning | Default |
|---|---|---|
| `team` | Your Access team name, `example-team` in `example-team.cloudflareaccess.com` | none |
| `audience` | The AUD tag of your Access application, or a list of up to 8 | none |
| `[login.login-cloudflare] confirm_new_machines` | A setting of the base: confirm each new kind of browser once | `true` |

Both are needed. An unknown key or a bad value turns the method off; the server still starts.
You find the AUD tag on the application's page in the Cloudflare dashboard.

## Privacy and security

- Stored: Access's public keys, and the last 10 identities whose token passed (identity, e-mail
  address when the token has one, time, client address). No token or header value is logged.
- A refused sign-in looks the same to the browser whatever the reason, except that a listed user
  on a browser that is not confirmed yet is told so; the reason's code is in the audit log.
- The only network request is the one for the public keys. The plugin starts no program.

More: [what a copied token is worth, what confirming and revoking protect, when Cloudflare cannot
be reached, and a server reachable from the internet](docs/security.md).

## Limits / not verified yet

- **Not tried with a real Cloudflare account or tunnel.** The recipe follows Cloudflare's
  documentation as read on 2026-12-27; the tests use a stand-in that adds a token it signs itself.
- Service tokens and the global session token are refused. The e-mail header and the
  `CF_Authorization` cookie are never read.
- A token that expires more than 31 days from now is refused.
- On a **unix socket** every process of yours can connect; it still needs a valid token.
- Signing out here does not end the session at Access. The page then stops signing in by itself
  until you press **Continue with Cloudflare Access** again.
- One team, no groups or other claims.

## Development

**The tests need the source of the login-oidc plugin**, because this plugin has its tokens checked
by it. Clone it beside this one, as `orberad-login-oidc`; and login-proxy, as `orberad-login-proxy`, for
the tests of both together. Elsewhere, set `ORBERAD_LOGIN_OIDC_TREE` and `ORBERAD_LOGIN_PROXY_TREE` to
their paths. Without them the tests that need them are skipped, most server and browser tests
among them, and each says what is missing.

```
git clone <the login-oidc repository> orberad-login-oidc
git clone <the login-proxy repository> orberad-login-proxy
git clone <this repository> orberad-login-cloudflare && cd orberad-login-cloudflare
python -m pip install -e "/path/to/orberad[dev]"   # the base with its test tools
python -m playwright install chromium         # once, for the browser tests
python -m pytest                              # unit, contract, server and browser tests
ruff format --check . && ruff check .
orberad plugin check .                           # with login-oidc installed
```

Neither `PYTHONPATH` nor installing the plugin is needed: pytest puts `src/` on the path, and the
servers that the tests start load the plugins through `[plugins] paths`. No test
reaches Cloudflare. For trying it by hand, `python tests/support/access.py --home DIR` makes a
key set and a token, and `tests/fakeproxy.py` adds the header as the tunnel would.

## Licence

AGPL-3.0-or-later, see [LICENSE](LICENSE).
