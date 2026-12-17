# Brand

## Idea

**raidee: see production without touching it.** The name contains *ray*: the ray that passes
through, like an X-ray. You see the inside without cutting. It also sounds like *ready*.

- **The symbol**: a **lens** (the circle), a **sweep** (three scan lines, like an X-ray) and an
  **orbiting dot**, the raidlet, stationed near the systems.
- **The tone**: calm, precise, undramatic. raidee observes, measures, explains. We write
  "read-only", "denied", "awaiting approval", never "attack blocked!".

## Files

| File | Use |
|---|---|
| `brand/logo.svg` | full logo (symbol + wordmark), light background |
| `brand/mark.svg` | symbol alone, light background: favicon, avatar, icon |
| `brand/mark-dark.svg` | symbol alone, dark background |
| `brand/raidlet.svg` | raidlet pictogram (diagrams, docs, Helm chart) |

To do before release: vectorize the wordmark (text → paths), and produce the 512 PNG and the
Helm chart `icon`.

## Colors

| Name | Hex (light) | Hex (dark) | Use |
|---|---|---|---|
| **Ray** (brand) | `#4C6FFF` | `#7B93FF` | lens, links, target names in the CLI, titles |
| **Glow** | `#7DD3FC` | `#7DD3FC` | the raidlet dot, rare accents |
| **Ink** | `#0F1B3D` | `#E8ECF8` | text, scan lines |
| **Paper** | `#F8FAFC` | `#0B1020` | backgrounds |

**Status** colors stay standard and reserved: green for success, yellow for warning, red for
error. They are **never** used as brand colors, and the brand color is never used for status.

## Typography

- **Text**: Inter, otherwise the system font (`system-ui`).
- **Code, CLI, identifiers**: JetBrains Mono, otherwise `ui-monospace`.
- The name is always written in lowercase: **raidee**, **raidlet**, **raidee-server**.

## In the terminal

No big ASCII banner. A single line, only in the output of `init`, `install` and `--version`:

```
◉ raidee 0.1.0 · voir la prod sans y toucher
```
