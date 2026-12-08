# The castle switcher

The gatehouse logo is the castle map: hover it (or focus it with the keyboard) to
switch to another local tool. Barbican's logo is the same map; both read this
file. The switcher is **links only**. Gatehouse never proxies another tool,
because a remote gatehouse session must not become a path into unauthenticated
loopback services.

## Defaults

```json
{
  "tools": [
    { "name": "gatehouse", "role": "human gate", "url": "/" },
    { "name": "barbican", "role": "command guard", "url": "http://127.0.0.1:4138/" }
  ]
}
```

Gatehouse is always present and is inserted first if a config omits it. Gatehouse
serves the current page; the other entries are plain links.

## Override

Create `$XDG_CONFIG_HOME/gatehouse/tools.json` (default
`~/.config/gatehouse/tools.json`):

```json
{
  "tools": [
    { "name": "gatehouse", "role": "human gate", "url": "/" },
    { "name": "barbican", "role": "command guard", "url": "http://127.0.0.1:4138/" },
    { "name": "armory",   "role": "capabilities",  "url": "https://armory.example/" }
  ]
}
```

Rules:

- `url` is a relative path (`/…`) or an absolute `http`/`https` URL.
  `javascript:`, `data:`, `file:`, and protocol-relative `//host` values are
  rejected.
- Loopback entries are hidden from a remote session: on a phone, `127.0.0.1` is
  the phone, not this machine. Configure a private-network URL for remote use.
- A missing or invalid file falls back to the built-in defaults.

## Mobile

The mobile inbox logo links to `/m/tools`, a full-page version of the same list.
It uses the same remote filtering.

## Barbican

```sh
cd ~/Projects/barbican
node src/cli.ts serve            # http://127.0.0.1:4138/
```

`barbican serve` is read-only, binds loopback only, and exposes `report`, `rules`,
`explain`, and `suggestions`. It never executes a command and never edits a
policy.
