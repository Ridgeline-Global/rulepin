# Rulepin

**Finds and reads the policy an administrator deployed for Anchor, and generates the documentation they deploy it from.**

Rulepin currently targets [Anchor](https://anchor.codes) exactly. It reads the policy format Anchor already has, from the places Anchor already looks. Making it work for other apps comes later.

| Platform | Where a policy can be |
| --- | --- |
| macOS | A configuration profile, or a JSON file |
| Windows | Group Policy values, one registry value holding JSON, or a JSON file |
| Linux | A JSON file |

## Who does what

- **Rulepin** finds the policy, reads it, turns native values into one JSON document, and reports a source it cannot read or two sources at once.
- **Anchor** validates the document against its own schema, enforces it, and decides what users see. Rulepin does not judge what a policy means.

## Use it

```ts
import { generateDocs, readPolicy } from "rulepin";

const { sources, conflict } = readPolicy(manifest);
const pages = generateDocs(manifest); // { "index.md": "---\ntitle: …", … }
```

- No sources means no policy. A source with a `reason` exists but cannot be used: stop, and never carry on as if there were no policy.
- Decode the sources in order, then report `conflict` if there is one.
- The [manifest](packages/node/lib/index.ts) says where the policy lives, how Group Policy values map onto it, and what the documentation says. Anchor builds it from its own schemas.

The documentation is Markdown with `title` and `description` front matter, ready for Astro and similar tools: a guide for each platform, and a page for each group of policies with an example for macOS, Windows and Linux.

## Command line

```sh
rulepin docs rulepin.json --out docs           # write the documentation
rulepin docs rulepin.json --out docs --check   # fail when it is out of date
rulepin read rulepin.json                      # what this machine holds, before Anchor validates it
```

See [Development](docs/development.md) to build, test and release it. [Research](docs/research.md) explains why the project exists. [MIT license](LICENSE).
