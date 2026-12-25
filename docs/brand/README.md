# Headquarter Brand Kit

The logo is the HQ monogram: "HQ" in Outfit Bold on the Ink tile, with the Ember power dot top right.

## What's Inside

- `logo/svg` and `logo/png`: the logo files.
  - `headquarter-icon`: the HQ monogram on its tile. The main logo and app icon.
  - `headquarter-icon-light`: Paper tile with an Ink edge, for dark backgrounds.
  - `headquarter-lockup`: icon plus wordmark. Use this wherever there is room. `-white` is for dark backgrounds.
  - `headquarter-wordmark`: "Headquarter" text only. `-white` is for dark backgrounds.
  - `headquarter-monogram`: the letters and dot without the tile. `-mono` is one colour, for print and stamps.
- `icons`: app icon PNGs from 16 to 1024 px, `favicon.ico` (16, 32, 48), `favicon.svg`, `apple-touch-icon-180.png`, `android-chrome-192.png` and `-512.png`, `maskable.svg` and `maskable-512.png`, `monochrome.svg` and `monochrome-512.png`, and a ready `site.webmanifest`.
- `social`: `github-avatar-500` and `banner-1280x640` (repo social preview, README header), as SVG and PNG.
- `colors`: `palette.css` (CSS variables with light and dark values), `tokens.json` and `palette.png`.

## Quick Use

Repo social preview: Settings, General, Social preview, upload `social/banner-1280x640.png`.

Website `<head>`:

```html
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon-180.png">
<link rel="manifest" href="/site.webmanifest">
<meta name="theme-color" content="#23303A">
```

Every icon, the favicon included, is the same mark on its tile: "HQ" and the power dot keep the same size and place on the tile at every size. The only exceptions are `maskable` and `monochrome`, which Android crops to a circle, so the mark sits inside its safe zone with extra room around it.

## Fonts

Outfit Bold (wordmark, headings) and Inter 400 and 600 (body), both free on Google Fonts. Self-host them as woff2 in the app, since Headquarter runs on the internal network. The logo SVGs have the text converted to outlines, so they need no fonts installed.

## Colors

| Name | Light | Dark | Use |
| --- | --- | --- | --- |
| Ink | #23303A | | Logo tile, text |
| Paper | #F7F5F0 | | Logo letters, background |
| Ember | #E07A5F | | The power dot. Logo only |
| HQ Slate | #3D6782 | #8DB4CC | Product accent: links, selection, active nav, focus ring, primary buttons |
| Ember text | #A84E32 | #E07A5F | Ember as words |
| Up | #3F7A5B | #6FA287 | Service healthy |
| Degraded | #8A5A0B | #E3B25A | Slow, flapping, warnings |
| Down | #B42318 | #FF8A80 | Unreachable, failed checks, alerts |

Every text colour is at least 4.5:1 on the page background of its theme; `palette.css` lists each ratio. Status colours always come with a word or icon (Up, Degraded, Down, Unknown), never colour alone.

## Rules

- Write the name as "Headquarter": capital H, one word. "HQ" is fine in the UI once the full name is on screen.
- Clear space around the icon is a quarter of its width. Smallest sizes: icon 16 px, lockup 120 px wide.
- The power dot is always ember and always top right. Never recolour it to show status.
- Never set the letters in another font or weight, or move the dot.
- Use the files as they are: no stretching, rotating, outlines, shadows, gradients or colours outside the palette.
- On dark backgrounds use the light icon or the `-white` lockup, never the ink tile on ink.

## Rebuilding

The SVGs and PNGs are generated from one geometry. Re-export PNGs from the SVGs rather than editing them by hand.

## Trademark

The Headquarter™ name and logo are trademarks of this project. The repository's license does not cover them or the image files in this folder, and nobody may use them for another project. See [TRADEMARKS.md](../../TRADEMARKS.md).
