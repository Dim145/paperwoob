# Interface design reference

The web interface follows the Figma file
[paperwoob](https://www.figma.com/design/zErDApvNCa0pphVgTbhuRa) (file key
`zErDApvNCa0pphVgTbhuRa`). The component library there is labelled
"provisional values": when implementing, read the current values from Figma
rather than trusting this snapshot.

## Screens (node ids)

| Node | Screen |
|---|---|
| `2:29` | Component library: buttons, badges, navigation, switch, field |
| `3:2` | 01 — Dashboard |
| `4:26` | 02 — Account page (telecom operator example) |
| `5:70` | 03 — Add an account (payroll example) |
| `6:97` | 04 — Interactive login with a verification code (modal over the page) |
| `8:114` | 05 — woob modules |
| `10:142` | 06 — Security |

Layout: 1440 px frames, 240 px left sidebar (product name, host name,
navigation, Paperless status and versions in the footer), content column of
1200 px.

## Design tokens (snapshot of 2026-11-29)

Colours (Figma variable → value):

| Token | Value | Use |
|---|---|---|
| `fond/papier` | `#f2f4f1` | page background ("paper") |
| `fond/feuille` | `#ffffff` | cards and tables ("sheet") |
| `trait/filet` | `#d6dbd4` | borders and rules |
| `texte/encre` | `#172338` | main text ("ink") |
| `texte/secondaire` | `#4e5b6e` | secondary text |
| `accent/tampon` | `#2340a0` | primary actions, links, active navigation ("stamp") |
| `accent/tampon-pale` | `#e6ebf8` | active navigation background |
| `etat/vert` / `etat/vert-pale` | `#1e7046` / `#e2f1e7` | OK status |
| `etat/rouge` / `etat/rouge-pale` | `#b3261e` / `#fbe8e6` | error status |
| `avis/jaune` / `avis/bord` / `avis/encre` | `#ffd94a` / `#d9ae00` / `#3f3000` | "delivery notice" banner and action-required badges |

Typography: **Atkinson Hyperlegible Next** (text) and **Atkinson Hyperlegible
Mono** (technical values such as module names), both under the SIL Open Font
License; they must be self-hosted (no CDN, strict CSP).

| Style | Size / line height | Weight |
|---|---|---|
| Brand | 20 / 24, letter-spacing -0.2 | 800 |
| Page title | 30 / 36, letter-spacing -0.3 | 700 |
| Summary | 19 / 28 | 400 |
| Section title | 19 / 26 | 700 |
| Body / body strong | 15 / 22 | 400 / 600 |
| Small / small strong | 13 / 18 | 400 / 600 |
| Technical (mono) | 13 / 18 | 400 |

The design also requires (spec EF-67) a dark theme following the system
preference and a usable mobile layout; Figma only shows the light desktop
version, so dark and mobile variants are derived from these tokens.
