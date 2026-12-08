<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Examples

## `scope.example.json`

The **scope** defines the authorized perimeter of a campaign. JSON does not allow comments, so the
fields are documented here:

| Field | Type | Meaning |
|-------|------|---------|
| `targets` | list of strings | The target URLs/hosts. **Every value is tokenized** before it reaches the model (it only ever sees `URL_001`, `HOST_INTERNAL_001`…). |
| `credentials` | object (string → string) | Optional known credentials (`user` → `password`). They are stored in the ephemeral vault and **never shown to the model**; they are rehydrated only inside a tool container. |
| `description` | string | A short free-text description of the target. It is tokenized too, then given to the model as context. Keep it short — it counts against `num_ctx`. |
| `session` | object | Optional **authenticated session**: `{"cookies": {name: value}, "headers": {name: value}}`. Its values are stored in the vault as secrets (**never shown to the model**) and injected into HTTP tools (`sqlmap --cookie`, `nuclei`/`httpx`/`katana`/`ffuf -H "Cookie: …"`) only inside the container. Needed for targets behind a login (DVWA, Mutillidae). |

Copy it, edit it, and point the CLI at it:

```bash
cp examples/scope.example.json scope.json
lethe run --scope scope.json --model-url http://localhost:11434/v1 \
          --model-name <your-model> --num-ctx 20000 --report report.md
```

> ⚠️ Only list targets you own or are explicitly authorized to test.

## Authenticated scans — `scope.dvwa-authenticated.example.json`

For targets behind a login, provide a valid session in `session`. Léthé does **not** log in for you
(by design); obtain a session cookie once, then paste it in. For DVWA:

```bash
# 1) grab the CSRF token + a session cookie, log in, keep the cookie jar
curl -s -c jar "http://localhost:8081/login.php" | grep -oE "user_token' value='[a-f0-9]+"   # -> token
curl -s -b jar -c jar --data "username=admin&password=password&Login=Login&user_token=<token>" \
     "http://localhost:8081/login.php" -o /dev/null
grep PHPSESSID jar     # -> the PHPSESSID value to paste into the scope's session.cookies
```

Then set `session.cookies` to `{"PHPSESSID": "<value>", "security": "low"}`.

> **Target addressing:** the toolbox container runs with host networking, so targets must be reachable
> from the host — use `http://localhost:<port>/…`, not a Docker container name.

