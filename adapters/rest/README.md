# Generic REST adapter

This adapter lets NOS manage any device or service that offers a JSON REST interface. It contains no knowledge of a
particular product: a **mapping file** (YAML) says which URLs to call and where each YANG leaf lives in the JSON
documents. Writing the mapping for a new product needs no code.

The adapter speaks the protocol `nos.adapter.v1`. It is a Python process (`bin/nos-rest-adapter`) that depends only
on the standard library, `PyYAML` and the adapter kit in `../sdk-python`.

## Files

| File | Role |
|---|---|
| `adapter.yaml` | Adapter package manifest and the schema of the settings |
| `bin/nos-rest-adapter` | Launcher |
| `nos_rest/mapping.py`, `pointer.py`, `templates.py` | Loading and checking of the mapping, JSON pointers, request templates |
| `nos_rest/client.py` | HTTP and TLS client (`http.client`, `ssl`) |
| `nos_rest/auth.py` | Basic, bearer and OAuth 2 client credentials |
| `nos_rest/paging.py` | Pagination |
| `nos_rest/adapter.py` | The twelve operations of the protocol |
| `yang/nos-rest-example.yang`, `mappings/example.yaml` | An invented example service |

## Settings and credentials

Settings are given in the device profile (`settings_schema` of `adapter.yaml`).

| Setting | Type | Meaning |
|---|---|---|
| `mapping` | string, required | Path of the mapping file |
| `base_url` | string, required | Root URL of the service, for example `https://device.example.net/api`. Every URL of the mapping starts with `{base_url}` |
| `auth` | string | `none`, `basic`, `bearer` or `oauth2_client_credentials`. Replaces the `auth` key of the mapping file |
| `token_url` | string | Full URL of the OAuth 2 token endpoint (needed for `oauth2_client_credentials`) |
| `timeout_s` | number | Time limit of one request in seconds (default 10, at most 300) |
| `ca_file` | string | PEM file with the certificates to trust; it replaces the system trust store |
| `allow_insecure_http` | boolean | Accept an `http://` `base_url` or `token_url`. Off by default; meant for tests and isolated lab networks |
| `verify_tls` | boolean | Only `true` is accepted. `false` is refused: use `ca_file` for a private certificate authority |

Secrets come from the credential references of the profile and are never part of the settings:

| Scheme | Credentials |
|---|---|
| `basic` | user name + secret `password` |
| `bearer` | secret `token` |
| `oauth2_client_credentials` | secrets `client_id` and `client_secret` |

## The mapping file

A mapping is a YAML document with these top-level keys. Unknown keys are refused, as are YAML aliases.

```yaml
auth: bearer              # none | basic | bearer | oauth2_client_credentials (default none)
rollback: inverse         # inverse | snapshot | none (default inverse)
resources: [...]          # configuration data
state: [...]              # read-only data (config false)
actions: [...]            # operations
pagination: {...}
fingerprint: {...}
notifications: {...}
```

### `resources`

Each item maps one YANG path (`/module:container/child`, no predicates) to HTTP operations.

| Key | Meaning |
|---|---|
| `path` | YANG path. Its first step carries the module prefix |
| `key` | Name (or list of names) of the key leaves of a list |
| `leaves` | `name: {pointer, type, required, values}`: where each leaf lives (see below) |
| `list`, `get`, `create`, `replace`, `update`, `delete` | Operations (see below) |

A resource with a `list` operation is a YANG list: the adapter reads every entry, following pages. A resource with
only `get` (and no `key`) is a container. Another resource whose path starts with this path is read once per entry,
and the key leaves of the parent can be used in its URLs.

Leaf keys: `pointer` is an RFC 6901 JSON pointer relative to the item; `type` is `string` (default), `number`,
`boolean` or `enum`; `required` makes a missing value a fault; `values` maps each YANG enum name to its JSON value
(only for `enum`).

Operation keys:

| Key | Meaning |
|---|---|
| `method` | `GET`, `PUT`, `PATCH`, `POST` or `DELETE` |
| `url` | Template starting with `{base_url}`; other variables are the leaves and the list keys, and are percent-encoded |
| `body` | JSON template; a variable is replaced by its JSON value (`'{"name": {name}}'`) |
| `read_pointer` | Where the useful JSON is in the response (`""`: the whole document; `/items`: the array of a `list`) |
| `headers` | Extra headers. `Authorization`, `Cookie`, `Host`, `Content-Length`, `Transfer-Encoding` and `Connection` are refused |
| `success_codes` | Accepted statuses (default `[200]`); any other status is a fault |

### `state`

Like `resources`, with the operations `list` and `get` only. The result of `get_state` has the same shape as
`get_config`.

### `actions`

```yaml
actions:
  - path: /nos-rest-example:reboot
    method: POST
    url: "{base_url}/actions/reboot"
    body: '{"delay": {delay}}'
    read_pointer: /result      # the output of the action; it must be a JSON object
    success_codes: [200]
```

The input of the action gives the variables of the URL and of the body. A missing variable, a missing output or an
output that is not an object is a `VALIDATION` fault.

### `pagination`

| Style | Options |
|---|---|
| `link_header` | The `Link: <url>; rel="next"` header; `items_pointer` optional |
| `cursor` | `next_pointer` (cursor of the next page; null or absent ends), `cursor_param`, `limit_param`, `page_size` |
| `offset` | `offset_param`, `limit_param`, `page_size`, `total_pointer` (optional; without it the end is a short or empty page) |

At most 1000 pages are read. A link to another origin, a repeated cursor and a repeated link are faults.

### `fingerprint`

Used to detect a change made outside NOS.

| `source` | Meaning |
|---|---|
| `etag` | The `ETag` header of `GET url` |
| `header` | The header named by `header` |
| `body_pointer` | The value at `pointer` in the JSON answer of `url` |
| `hash` | SHA-256 of the whole configuration as the adapter reads it |

`etag`, `header` and `body_pointer` give a `DEVICE_SIGNATURE`; `hash` gives a `HASH_OF_CONFIG`.

### `notifications`

```yaml
notifications:
  style: poll        # poll | sse
  url: "{base_url}/events"
  interval_s: 30     # poll only
  read_pointer: /events
```

`poll`: the first read is the reference; each later change of the JSON at `read_pointer` is one notification whose
payload is the new value. `sse`: each server-sent event is one notification, its `data` is the payload (a text that
is not JSON is sent as a JSON string). A mapping without this section makes `notifications` unsupported.

### Complete example

```yaml
auth: bearer
rollback: inverse

resources:
  - path: /nos-rest-example:inventory/item
    key: id
    leaves:
      id: {pointer: /id, type: string, required: true}
      name: {pointer: /label, type: string}
      quantity: {pointer: /qty, type: number}
    list:   {method: GET, url: "{base_url}/items", read_pointer: /items}
    get:    {method: GET, url: "{base_url}/items/{id}"}
    create:
      method: POST
      url: "{base_url}/items"
      body: '{"id": {id}, "label": {name}, "qty": {quantity}}'
      headers: {Content-Type: application/json}
      success_codes: [201]
    replace:
      method: PUT
      url: "{base_url}/items/{id}"
      body: '{"label": {name}, "qty": {quantity}}'
      success_codes: [200, 204]
    update:
      method: PATCH
      url: "{base_url}/items/{id}"
      body: '{"label": {name}, "qty": {quantity}}'
      success_codes: [200, 204]
    delete: {method: DELETE, url: "{base_url}/items/{id}", success_codes: [200, 204]}

state:
  - path: /nos-rest-example:service-state
    leaves:
      version: {pointer: /version, type: string}
    get: {method: GET, url: "{base_url}/status"}

actions:
  - path: /nos-rest-example:reboot
    method: POST
    url: "{base_url}/actions/reboot"
    body: '{"delay": {delay}}'
    read_pointer: /result

pagination: {style: link_header}
fingerprint: {source: etag, url: "{base_url}/items"}
notifications: {style: poll, url: "{base_url}/events", interval_s: 30, read_pointer: /events}
```

## Behaviour and guarantees

**Transport.** HTTPS with certificate and host name verification, TLS 1.2 or later. HTTP is refused unless
`allow_insecure_http` is on. A redirect is never followed (it is a `REJECTED_BY_DEVICE` fault): the credentials
cannot be sent to another host. A request can only go to the origin of `base_url`. A response body is read only up to
16 MiB, counted while it is read and checked against `Content-Length` before.

**Faults.** 401 is `AUTH_FAILED`; 409 is `CONFLICT`; other 4xx and any redirect are `REJECTED_BY_DEVICE`; 5xx, a cut or
refused connection and a TLS failure are `UNREACHABLE` (retryable); a timeout is `TIMEOUT`; a response that is too
large, not JSON, or not shaped as the mapping says is `VALIDATION`. A fault text holds no URL, header, body or secret.

**Retries.** `GET`, `PUT` and `DELETE` are tried again twice after a transport failure or a 502, 503 or 504 status.
`POST` and `PATCH` are never sent twice.

**OAuth 2.** The token is fetched on first use, kept until shortly before `expires_in`, and fetched again after that.
A 401 answer gives one renewal and one retry, then `AUTH_FAILED`.

**Transactions.** `prepare` only reads: it reads the previous value of every touched resource (a 404 means absent) and
plans the requests of `diff_to_requests` (creations and updates parents first, deletions children first). `commit`
sends exactly those requests in that order. The adapter declares `atomic_commit: false`.

- `rollback: inverse` or `snapshot`: if a request fails, the applied requests are undone in reverse order (a created
  resource is deleted, an updated or deleted one is put back from the value read by `prepare`, as the service gave it
  to us, unmapped fields included), and the fault says `UNCHANGED`. If the undo fails too, the fault says `MODIFIED`
  (or `UNCERTAIN` when nothing is known to have been applied). `revert` undoes a committed transaction the same way and
  does nothing the second time. A step whose previous value cannot be read (no `get` operation) is reported as a plan
  warning and cannot be undone.
- `rollback: none`: nothing is undone; a failure after some requests says `MODIFIED`, and `revert` is not supported.

**Secrets.** Passwords, tokens and client secrets are never logged, put in a fault text, a plan step or a `repr`.

## Limits

- A list item is read as one JSON object; a leaf that is not a scalar or a leaf nested in an array is not mapped.
- The previous values are read before the changes, not locked: a change made by someone else between `prepare` and
  `commit` is not detected unless the service refuses it.
- Notifications are polled or streamed; other styles (WebSocket, webhooks) are not supported.
- Partial merges send the body template as written; build the body from the leaves of the change.

## Writing the mapping of a new product

1. Write or pick the YANG module for the data you want to manage (`yang/`).
2. For each top-level object of the service, add a `resources` item: the YANG path, the JSON pointer of each leaf,
   the `key`, and the operations the service offers. Start with `list` or `get` and check `get_config`.
3. Add `create`, `replace`, `update` and `delete` for what NOS may change. Prefer `get` too: it gives the previous
   value that makes a rollback possible.
4. Set `pagination`, `fingerprint` and, if the service has one, `notifications` and `state`.
5. Choose `rollback`: `inverse` if every change can be put back with the operations above, `snapshot` if the service
   restores a whole object, `none` otherwise.
6. In the device profile set `mapping`, `base_url`, and the credentials of the scheme you chose.

## Tests

```sh
python3 -m pytest -q adapters/rest/tests
```

The tests run against `tests/rest_sim.py`, an invented service on the loopback address (standard library only).
