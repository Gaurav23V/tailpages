# tailpages

A single page that lists every website, PDF, and artifact currently hosted on my machine and shared over Tailscale.

## Why

I host a lot of things on this machine and expose them over Tailscale — small websites, PDFs, and throwaway HTML artifacts that agents make to explain something. Over time it gets hard to remember what is running on which port, or even what exists at all.

`tailpages` is the centralised place I open to see everything that is currently hosted. The page itself is hosted on this machine and reachable only over Tailscale.

## What it does

- Collects everything currently served from a port on this machine and exposed over Tailscale — websites, PDFs, HTML artifacts, anything.
- Shows all of them as a collection of tabs on one page.
- Lets me close a service when it is no longer needed: I click X on an item, confirm once, and the service listening on that port is stopped. Nothing else.

## A typical case

I render a PDF, host it for a while, and share the Tailscale link with a friend. Once they have looked, I open `tailpages`, click X next to the PDF, confirm, and the service behind that port is stopped. The entry is no longer cluttering the collection.

Same for the many one-off HTML pages agents generate — hosted on Tailscale, linked to me, and then done.

## Non-goals

- No deployments, editing, or orchestration.
- Stopping is deliberately simple: stop the service behind that port. Nothing more.

## Status

Idea only — nothing implemented yet.
