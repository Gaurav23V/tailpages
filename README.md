# tailpages

A single page that lists every website, PDF, and artifact currently hosted on my machine and shared over Tailscale.

## Why

I host a lot of things on this machine and expose them over Tailscale — small websites, PDFs, and throwaway HTML artifacts that agents make to explain something. Over time it gets hard to remember what is running on which port, or even what exists at all.

`tailpages` is the centralised place I open to see everything that is currently hosted. The page itself is hosted on this machine and reachable only over Tailscale.

## What it does

- Collects everything currently served over Tailscale on this machine — direct listeners on the Tailscale address or wildcard bind, and `tailscale serve` handlers (proxied backends, files, directories, text).
- Shows all of them as a collection of tabs on one page, with live refreshes.
- Lets me close a service when it is no longer needed: I click X on an item, confirm once, and the service listening on that port is stopped. Nothing else.

## A typical case

I render a PDF, host it for a while, and share the Tailscale link with a friend. Once they have looked, I open `tailpages`, click X next to the PDF, confirm, and the service behind that port is stopped. The entry is no longer cluttering the collection.

Same for the many one-off HTML pages agents generate — hosted on Tailscale, linked to me, and then done.

## How it works

- Only the tailnet owner can open the page or call its API; every request is checked against the owner's Tailscale identity via `tailscale whois` (through the local tailscaled socket). A friend on a shared node gets 403.
- Discovery polls every few seconds: it reads TCP listeners from `/proc/net/tcp*` (only processes owned by you), keeps binds on the Tailscale IP or wildcard, and reads Tailscale Serve config from the LocalAPI. Non-HTTP listeners are ignored. Metadata comes from a quick HTTP probe, cached briefly.
- Stopping a direct listener stops the process that owns that socket. If it belongs to a dedicated user systemd service (for example `t3code.service`), the unit is stopped with `systemctl --user stop` so it doesn't restart; otherwise the PID is signalled via `pidfd` (SIGTERM, then SIGKILL after a short grace period).
- Stopping a static Tailscale Serve handler (file/directory/text/redirect) removes exactly that handler from the Serve config, using `If-Match` on the config ETag. The file stays on disk.
- Stopping a proxied Tailscale Serve backend stops the backend process; the Serve mapping itself is left alone.
- Root-owned and system services are never shown or touched. No `sudo`.

## Non-goals

- No deployments, editing, or orchestration.
- Stopping is deliberately simple: stop the service behind that port. Nothing more.

## Running it

Requires Linux and a running Tailscale daemon. The binary listens only on this machine's Tailscale IPv4 address (port 4173 by default; set `TAILPAGES_PORT` to change it).

```sh
go build -o tailpages .
./tailpages
```

Install as a user service:

```sh
make install
systemctl --user daemon-reload
systemctl --user enable --now tailpages.service
```

Then open `http://<machine>.<tailnet>.ts.net:4173/`.

Requirements on the Tailscale side:

- The tailscaled socket (`/run/tailscale/tailscaled.sock`) must be readable by your user, and your user must be the Tailscale operator for handler removal.
- `tailscale serve` handlers are only shown when proxied backends are running as your user.

## Status

Built and running as a user service.
