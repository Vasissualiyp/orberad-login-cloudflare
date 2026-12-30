# Cloudflare Access sign-in: what it protects

## What a token is worth to someone who copies it

The token is a bearer token: it is not tied to the browser, the address or the connection.
Whoever gets hold of a valid one (from a browser's developer tools, a log, a proxy, a process of
yours that reads it) can present it until it expires, through anything that reaches the tunnel's
listener: on the unix socket every process of yours can. Through Access, a copied token arrives
beside Access's own one or is replaced by it (Cloudflare's documentation does not say which); the
server refuses a request with the header twice. With the same User-Agent as a browser you
confirmed, a copied token signs in. What limits it: the token's expiry (one more than 31 days
ahead is refused), the listener (only the proxy one; the token means nothing on the others), and
the identity (only one you listed). Keep the socket to yourself, do not log the header, and end the session at Access
after a theft.

## What a "kind of browser" is, and what confirming and revoking protect

The token names a person, not a device. So the plugin makes a hint from the identity and the
browser's User-Agent without its digits, dots and underscores, and the base remembers and blocks
that hint: "this kind of browser of this user". An update of the browser or the system keeps it.

What it does:

- A kind of browser that was never confirmed for that user has to be confirmed once (with
  confirmation on, the default).
- Revoking a device blocks that kind of browser for that user from signing in by itself again, not
  your other browsers. Two machines with the same browser and system share a hint: revoking one
  blocks both, until `orberad web login unblock login-cloudflare <hint>`.

What it does **not** do: stop someone who has your Access session or your account at the identity
provider behind Access. The User-Agent is chosen by the browser, and every site you visit can read
yours. Whoever signs in at Access as you and copies the User-Agent of a browser you confirmed and
did not revoke gets in without being asked. With `confirm_new_machines = false` any other
User-Agent gets in too. The lock is the sign-in at Access: give it a second factor, and when a
device is lost or stolen **end its session at Cloudflare Access** (or remove the user there) as
well as here.

Revoking a device ends every session that this method made for the same user in the same kind of
browser, a second machine with that browser included. Sessions of your other browsers and of other
sign-in methods stay: after a theft, end those of the lost device too, or all others at once.

## When Cloudflare cannot be reached

The server fetches Access's public keys from your team's address and keeps them. Cloudflare changes
them every few weeks; a token with a new key causes one more fetch, at most one a minute. If the
address cannot be reached, the kept keys serve for 24 hours after the last good fetch, then every
sign-in by this method is refused until a fetch works. Sessions you already have stay.

A fetch waits at most 5 seconds, and strangers can cause at most two a minute. While the address
hangs, the login page, pairing on the host's own address and stopping the server are not held up;
a sign-in through the tunnel that comes just when a fetch is due (keys an hour old, or a key the
server has not seen) waits those 5 seconds, also a pairing there that confirms the machine.

## A server reachable from the internet

This method counts as single sign-on, so it is enough on its own once an identity is listed. While
its settings are missing or broken, login-oidc is missing, or no proxy listener has
`cf-access-jwt-assertion` in `identity_headers`, the listed identities count for nothing: such a
server does not start with this method alone, and your last other method cannot be removed. A certs
address that does not answer changes neither. Run `orberad login-cloudflare check` before every
restart after a change. If the server does not start, correct the settings or run
`orberad web login add password --totp`, which needs no running server; while it runs, `orberad web pair`
is the way back.
