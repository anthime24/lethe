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

Copy it, edit it, and point the CLI at it:

```bash
cp examples/scope.example.json scope.json
lethe run --scope scope.json --model-url http://localhost:11434/v1 \
          --model-name <your-model> --num-ctx 20000 --report report.md
```

> ⚠️ Only list targets you own or are explicitly authorized to test.
