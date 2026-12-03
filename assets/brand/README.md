Koffer brand marks
==================

The Koffer mark is an attaché case seen from the front: a handle, a lid seam
and one brass clasp with a keyhole.

Files
-----

| File                                              | Use                                                        |
|---------------------------------------------------|------------------------------------------------------------|
| [`../../web/favicon.svg`](../../web/favicon.svg)  | Favicon and default header logo: the case on a green tile  |
| `koffer-mark.svg`                                 | Large sizes (48 px and up) on light backgrounds            |
| `koffer-mark-dark.svg`                            | Large sizes on dark backgrounds                            |
| `koffer-mark-small.svg`                           | 32 px and below on light backgrounds (no seam or keyhole)  |
| `koffer-mark-small-dark.svg`                      | 32 px and below on dark backgrounds                        |

The favicon is a tile so that it reads in both light and dark mode without CSS:
Koffer's CSP (`style-src 'self'`) also applies to the SVGs it serves, so the
files use no `<style>` element or media queries.

Colours
-------

| Name   | Hex       | Use                                         |
|--------|-----------|---------------------------------------------|
| Green  | `#0f5132` | Case on light backgrounds, tile, keyhole    |
| Brass  | `#b8913a` | Clasp and lid seam                          |
| Cream  | `#f4efe1` | Case on dark backgrounds and on the tile    |

Brass is for shapes only: it doesn't have enough contrast for small text on
either green or cream. Use cream text on green, or green text on cream.
